/// <reference types="chrome" />

// Content script (isolated world). Three jobs:
//   1. Inject the page-world provider (`provider.js`) so the RP page can
//      call `window.vtaWallet.login(...)`.
//   2. Relay each provider request to the background service worker and
//      post the response back into the page.
//   3. Catch a person's click on a trigger link (a sign-in QR code that is also
//      a link) and hand it to the worker instead of navigating — see
//      `trigger-link-click.ts`. Nothing about the result reaches the page.
//      After that click it reads the number the portal shows for the request
//      and hands it to the worker too (contract C11).

import { installTriggerLinkClickHandler } from "./trigger-link-click.js";
import { PageRefusal, forwardedCode } from "./page-error.js";
import type {
  BridgeMethod,
  ContentResponse,
  InpageRequest,
  RuntimeLoginResponse,
} from "./bridge-protocol.js";

// A content script is injected as a *classic* script and cannot `import`,
// so this file must bundle to a single self-contained chunk. It is built on
// its own (`vite.config.content.ts`, `codeSplitting: false`), which is what
// lets it import the trigger-link parser from core: there is no other entry to
// share a chunk with. The protocol string constants are still inlined rather
// than imported, so `bridge-protocol.ts` (and everything it names) stays out
// of the page's process; `page-facing-surface.test.mts` checks them against it.
const INPAGE_SOURCE = "vta-wallet/inpage";
const CONTENT_SOURCE = "vta-wallet/content";
const RUNTIME_LOGIN = "vta-wallet/login";
const RUNTIME_LOGIN_DIDCOMM = "vta-wallet/login-didcomm";
const RUNTIME_APPROVE_SESSION_STEP_UP = "vta-wallet/approve-session-step-up";
const RUNTIME_API_GET = "vta-wallet/api-get";
const RUNTIME_API_POST = "vta-wallet/api-post";
const RUNTIME_MEDIATOR_STATUS = "vta-wallet/mediator-status";
const RUNTIME_SIGN_TRUST_TASK = "vta-wallet/sign-trust-task";
const RUNTIME_VAULT_PROXY_LOGIN_PAGE = "vta-wallet/vault-proxy-login-page";
const RUNTIME_WALLET_PROFILE = "vta-wallet/wallet-profile";
const RUNTIME_VAULT_LIST_PAGE = "vta-wallet/vault-list-page";
const RUNTIME_REQUEST_TASK = "vta-wallet/request-task";
const RUNTIME_DISCLOSE = "vta-wallet/disclose";
const RUNTIME_APPROVER_IDENTITY = "vta-wallet/approver-identity";
const RUNTIME_APPROVE_STEP_UP = "vta-wallet/approve-step-up";
const RUNTIME_ATTEST_APPROVER = "vta-wallet/attest-approver";
const RUNTIME_APPROVE_DECISION = "vta-wallet/approve-decision";
const RUNTIME_BROADCAST_EVENT = "vta-wallet/broadcast-event";
const RUNTIME_TRIGGER_LINK = "vta-wallet/trigger-link";
const RUNTIME_TRIGGER_LINK_NUMBER = "vta-wallet/trigger-link-number";
const RUNTIME_WALLET_READY = "vta-wallet/wallet-ready";
const RUNTIME_ROOMS_PAGE = "vta-wallet/rooms-page";
const RUNTIME_DIRECTORY_PAGE = "vta-wallet/directory-page";
const RUNTIME_GIT_PAGE = "vta-wallet/git-page";
const RUNTIME_PAYMENTS_PAGE = "vta-wallet/payments-page";
const RUNTIME_ELECTIONS_PAGE = "vta-wallet/elections-page";
const RUNTIME_NOTIFICATIONS_PAGE = "vta-wallet/notifications-page";
const ROOM_FILES_PAGE_PORT = "vta-wallet/room-files-page";
/** `ROOM_WATCH_PAGE_PORT` in bridge-protocol.ts, inlined for the same reason. */
const ROOM_WATCH_PAGE_PORT = "vta-wallet/room-watch-page";

// ─── 1. The page-world provider ───
// This script runs in an isolated world, so `window.vtaWallet` is defined by
// `provider.js`, which `content-registration.ts` registers in the MAIN world
// for the same origins. It is not injected from here: that needed it to be a
// web-accessible resource, which any site could fetch to detect the wallet.

// Page-facing provider method → runtime message type. Exhaustive by design: see
// the note at the call site about why an unknown method must not fall through.
// Typed by `BridgeMethod`, not `string`: adding a page-facing provider method
// to the union without giving it a runtime type here is a compile error. The
// method is thereby forced to exist, and — via `PAGE_FACING_RUNTIME_TYPES`,
// which the same union is checked against — forced to be origin-checked.
const RUNTIME_TYPE_BY_METHOD: Record<BridgeMethod, string> = {
  login: RUNTIME_LOGIN,
  loginDidcomm: RUNTIME_LOGIN_DIDCOMM,
  approveSessionStepUp: RUNTIME_APPROVE_SESSION_STEP_UP,
  apiGet: RUNTIME_API_GET,
  apiPost: RUNTIME_API_POST,
  mediatorStatus: RUNTIME_MEDIATOR_STATUS,
  signTrustTask: RUNTIME_SIGN_TRUST_TASK,
  proxyLogin: RUNTIME_VAULT_PROXY_LOGIN_PAGE,
  walletProfile: RUNTIME_WALLET_PROFILE,
  vaultList: RUNTIME_VAULT_LIST_PAGE,
  requestTask: RUNTIME_REQUEST_TASK,
  disclose: RUNTIME_DISCLOSE,
  approverIdentity: RUNTIME_APPROVER_IDENTITY,
  approveStepUp: RUNTIME_APPROVE_STEP_UP,
  attestApprover: RUNTIME_ATTEST_APPROVER,
  approveDecision: RUNTIME_APPROVE_DECISION,
  rooms: RUNTIME_ROOMS_PAGE,
  directory: RUNTIME_DIRECTORY_PAGE,
  git: RUNTIME_GIT_PAGE,
  payments: RUNTIME_PAYMENTS_PAGE,
  elections: RUNTIME_ELECTIONS_PAGE,
  notifications: RUNTIME_NOTIFICATIONS_PAGE,
};

// ─── 2. Relay provider → background → provider. ───
window.addEventListener("message", (event: MessageEvent) => {
  if (event.source !== window) return;
  // Same origin as well as same window. `event.source === window` already means
  // the sender is code running in this frame, so on its own this line closes
  // nothing — it is here because "the origin is never checked" should not be
  // something a reader has to reason their way out of, and because the two
  // checks would fail for different reasons if a later change loosened either.
  // Either way the origin the background acts on is never this one: it
  // overwrites the body's `origin` with the browser-attested `sender.origin`
  // and rejects a page-facing message that has none.
  if (event.origin !== window.origin) return;
  const req = event.data as InpageRequest | undefined;
  if (!req || req.source !== INPAGE_SOURCE) return;
  if ((req as unknown as { kind?: unknown }).kind === "roomFile") {
    relayRoomFile(req as unknown as RoomFileFrame);
    return;
  }
  if ((req as unknown as { kind?: unknown }).kind === "roomWatch") {
    relayRoomWatch(req as unknown as RoomFileFrame);
    return;
  }

  void (async () => {
    let response: ContentResponse;
    try {
      // An explicit table, and an *unknown method is an error*.
      //
      // This used to be a ternary chain whose final arm was `RUNTIME_LOGIN`, so
      // any method name it did not recognise — a typo, a future method this
      // build predates, anything a page cared to invent — silently became a
      // login request. Failing closed on an unrecognised name costs nothing and
      // removes a whole class of surprise.
      const runtimeType = RUNTIME_TYPE_BY_METHOD[req.method];
      if (!runtimeType) {
        throw new PageRefusal(`unsupported method: ${String(req.method)}`, "invalidCall");
      }
      const runtimeResponse = (await chrome.runtime.sendMessage({
        type: runtimeType,
        params: req.params,
        // The background overwrites this with the browser-attested
        // `sender.origin`. It is sent only as a diagnostic; nothing downstream
        // trusts it, and nothing here can make it trustworthy — a compromised
        // renderer is precisely what a content script is meant to survive.
        origin: window.location.origin,
      })) as RuntimeLoginResponse;

      response = runtimeResponse.ok
        ? { source: CONTENT_SOURCE, id: req.id, ok: true, result: runtimeResponse.result }
        : {
            source: CONTENT_SOURCE,
            id: req.id,
            ok: false,
            error: runtimeResponse.error,
            // Only a code that is one name crosses into the page.
            code: forwardedCode(runtimeResponse.code),
          };
    } catch (e) {
      // The worker did not answer (an extension reload, a worker that is
      // gone), or the call named no method this wallet serves.
      response = {
        source: CONTENT_SOURCE,
        id: req.id,
        ok: false,
        error: e instanceof Error ? e.message : String(e),
        code: e instanceof PageRefusal ? e.code : "walletUnavailable",
      };
    }
    window.postMessage(response, window.origin);
  })();
});

// ─── 2b. Room-file transfers: one port per transfer, page ⇄ background. ───
//
// `window.vtaWallet.rooms.{getFile,putFile}` (P7b). The page's frames carry a
// transfer id and one protocol message (`RoomFilesPageOpen`, then data on a
// put); each transfer gets its own port to the background, which checks the
// page's portal and grant on the port's browser-attested origin — never on
// anything in a frame — and relays to the offscreen document. Closing the port
// stops the transfer. What comes back is posted to the page as it arrives:
// progress, and a download's bytes only once the whole file has verified.
interface RoomFileFrame {
  source: typeof INPAGE_SOURCE;
  kind: "roomFile";
  id: string;
  msg: { kind?: unknown } & Record<string, unknown>;
}

const roomFilePorts = new Map<string, chrome.runtime.Port>();

function relayRoomFile(frame: RoomFileFrame): void {
  if (typeof frame.id !== "string" || !frame.msg || typeof frame.msg !== "object") return;
  const back = (msg: unknown) =>
    window.postMessage({ source: CONTENT_SOURCE, kind: "roomFile", id: frame.id, msg }, window.origin);
  let port = roomFilePorts.get(frame.id);
  if (frame.msg.kind === "cancel") {
    port?.disconnect();
    roomFilePorts.delete(frame.id);
    return;
  }
  if (!port) {
    try {
      port = chrome.runtime.connect({ name: ROOM_FILES_PAGE_PORT });
    } catch (e) {
      back({ kind: "failed", error: e instanceof Error ? e.message : String(e), code: "walletUnavailable" });
      return;
    }
    roomFilePorts.set(frame.id, port);
    port.onMessage.addListener((m: unknown) => back(m));
    port.onDisconnect.addListener(() => {
      void chrome.runtime.lastError;
      roomFilePorts.delete(frame.id);
      back({ kind: "closed" });
    });
  }
  port.postMessage(frame.msg);
}

// ─── 2c. Room watches: one port per watch, page ⇄ background. ───
//
// `window.vtaWallet.rooms.watch` (P7b). The page's frames carry a watch id and
// one message (`RoomWatchPageMessage`); each watch gets its own port to the
// background, which checks the page's portal and share on the port's
// browser-attested origin, never on a frame. What comes back — the watch's
// state, and that the room changed — is posted to the page as it arrives.
// Closing the port (the page's `stop`, or the tab going away) cancels the watch.
const roomWatchPorts = new Map<string, chrome.runtime.Port>();

function relayRoomWatch(frame: RoomFileFrame): void {
  if (typeof frame.id !== "string" || !frame.msg || typeof frame.msg !== "object") return;
  const back = (msg: unknown) =>
    window.postMessage({ source: CONTENT_SOURCE, kind: "roomWatch", id: frame.id, msg }, window.origin);
  let port = roomWatchPorts.get(frame.id);
  if (frame.msg.kind === "stop") {
    port?.disconnect();
    roomWatchPorts.delete(frame.id);
    return;
  }
  if (!port) {
    try {
      port = chrome.runtime.connect({ name: ROOM_WATCH_PAGE_PORT });
    } catch (e) {
      back({ kind: "failed", error: e instanceof Error ? e.message : String(e), code: "walletUnavailable" });
      back({ kind: "closed" });
      return;
    }
    roomWatchPorts.set(frame.id, port);
    port.onMessage.addListener((m: unknown) => back(m));
    port.onDisconnect.addListener(() => {
      void chrome.runtime.lastError;
      roomWatchPorts.delete(frame.id);
      back({ kind: "closed" });
    });
  }
  port.postMessage(frame.msg);
}

// ─── 3. Forward background broadcasts (wallet lifecycle events) into
//        the page world. ───
// Background fires these on unlock / lock / connection change. Pages
// that listen for the corresponding `vtawallet:<kind>` window event can
// react — typically retry an operation that failed during the gap. RPs
// that don't listen aren't affected (the broadcasts are best-effort).
chrome.runtime.onMessage.addListener((message) => {
  const m = message as { type?: string; event?: string; detail?: unknown };
  if (m?.type !== RUNTIME_BROADCAST_EVENT || typeof m.event !== "string") return;
  window.postMessage(
    {
      source: CONTENT_SOURCE,
      kind: "event",
      event: m.event,
      ...(m.detail ? { detail: m.detail } : {}),
    },
    window.origin,
  );
});

// ─── 4. Same-device trigger links (VTI-LNK-056). ───
// The worker's answer is deliberately not awaited or read: the page must not
// learn what the wallet decided about a link it was shown.
//
// With no active VTA connection the click is not taken at all, so a browser
// with the plugin but no wallet behaves exactly as one without it (C2: the
// click lands on the link host's no-wallet page). The flag starts false and is
// asked of the background, then asked again on every wallet lifecycle event
// (connect, disconnect, lock, unlock); a click before the first answer simply
// navigates. The content script cannot read local storage itself: the
// background closes it to content scripts, because it holds security decisions.
let walletReady = false;
function refreshWalletReady(): void {
  try {
    void chrome.runtime
      .sendMessage({ type: RUNTIME_WALLET_READY })
      .then((res: { ok?: boolean; result?: { ready?: unknown } } | undefined) => {
        walletReady = res?.ok === true && res.result?.ready === true;
      })
      .catch(() => undefined);
  } catch {
    // Extension context invalidated: leave every click to the browser.
  }
}
refreshWalletReady();
try {
  chrome.runtime.onMessage.addListener((message) => {
    if ((message as { type?: string })?.type === RUNTIME_BROADCAST_EVENT) refreshWalletReady();
  });
} catch {
  // Extension context invalidated.
}
installTriggerLinkClickHandler(window, {
  walletReady: () => walletReady,
  now: () => Math.floor(Date.now() / 1000),
  send: (activation) => {
    void chrome.runtime
      .sendMessage({
        type: RUNTIME_TRIGGER_LINK,
        link: activation.link,
        origin: activation.origin,
        ...(activation.intent ? { intent: activation.intent } : {}),
      })
      .catch(() => undefined);
  },
  sendNumber: (n) => {
    void chrome.runtime
      .sendMessage({
        type: RUNTIME_TRIGGER_LINK_NUMBER,
        requestId: n.requestId,
        matchNumber: n.matchNumber,
        origin: n.origin,
      })
      .catch(() => undefined);
  },
});

// ─── 5. Emit `ready` on initial content-script load. ───
// Fires once per fresh content-script instance. On extension reload,
// the OLD content script in this tab is orphaned (`chrome.runtime`
// calls all fail with "Extension context invalidated"). The
// background's onInstalled handler reloads matching tabs to inject a
// new content script, which fires this event — so a page that
// listened can clear stale error state from the gap.
window.postMessage(
  { source: CONTENT_SOURCE, kind: "event", event: "ready" },
  window.origin,
);
