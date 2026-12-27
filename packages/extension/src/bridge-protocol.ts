// Wire protocol for the RP-page ↔ wallet login bridge.
//
// Three execution contexts are involved:
//   1. page world      — the RP's own JS + our injected `provider.ts`
//      (`window.vtaWallet`). Talks to (2) via `window.postMessage`.
//   2. content world    — `content.ts` (isolated content script). Relays
//      between (1) and (3). Talks to (3) via `chrome.runtime.sendMessage`.
//   3. service worker  — `background.ts`. Runs the SIOPv2 login.
//
// page ↔ content messages are tagged with `source` so we ignore the
// page's unrelated `postMessage` traffic. Each request carries a `id`
// the provider uses to correlate the eventual response.

import type { AdminScope } from "@openvtc/pnm-core";

import type { PageErrorCode, PageFailure } from "./page-error.js";

/** `source` on messages the injected provider posts toward the content script. */
export const INPAGE_SOURCE = "vta-wallet/inpage" as const;
/** `source` on messages the content script posts back toward the provider. */
export const CONTENT_SOURCE = "vta-wallet/content" as const;

/** RP-callable wallet methods. `login` = REST SIOPv2; `loginDidcomm` =
 *  DIDComm authcrypt-sender auth; `approveSessionStepUp` = sign the holder's
 *  approval of an RP's session step-up;
 *  `apiGet` = authenticated GET proxied through the wallet (avoids the
 *  page's cross-origin CORS block). */
export type BridgeMethod =
  | "login"
  | "loginDidcomm"
  | "approveSessionStepUp"
  | "apiGet"
  | "apiPost"
  | "mediatorStatus"
  | "signTrustTask"
  | "proxyLogin"
  | "walletProfile"
  | "vaultList"
  | "requestTask"
  | "disclose"
  | "approverIdentity"
  | "approveStepUp"
  | "attestApprover"
  | "approveDecision"
  | "rooms"
  | "directory"
  | "git"
  | "payments"
  | "elections"
  | "notifications";

/** Parameters for `window.vtaWallet.login(...)` (REST SIOPv2).
 *  @deprecated Legacy sign-in (sign-in contract C7); kept working. New pages
 *  use wallet sign-in with a trigger link. */
export interface LoginParams {
  /** The RP's identifier (its server DID). It is the `recipient` of both auth
   *  documents, and every reply must be signed by it. */
  rpDid: string;
  /** The RP's Trust Task base, e.g. `https://admin.webvh.storm.ws/api`. The
   *  documents are POSTed to `{baseUrl}/trust-tasks`. Supplied by the RP
   *  because the API host need not match the DID's domain (did:webvh
   *  domain ≠ admin host). */
  baseUrl: string;
  /**
   * Optional `did:key` for the RP to bind to this login's session
   * (`auth/authenticate/0.3` `sessionKey`). The page generates it and keeps
   * the private half, ideally as a non-extractable WebCrypto key. The wallet
   * puts it inside the document it signs, so the RP accepts that key's proofs
   * as the user for this session only, and never for a step-up approval.
   *
   * Anything that is not a `did:key` is refused before the wallet signs, and
   * the consent prompt tells the user the site is getting a session key.
   */
  sessionKey?: string;
}

/** Parameters for `window.vtaWallet.loginDidcomm(...)` (DIDComm transport).
 *  @deprecated Legacy sign-in (sign-in contract C7); kept working. New pages
 *  use wallet sign-in with a trigger link. */
export interface DidcommLoginParams {
  /** The RP's control DID — authcrypt recipient + the DID the RP ACL-checks. */
  controlDid: string;
  /** The RP's mediator DID (from the control DID's DIDCommMessaging service).
   *  Seeds the DIDComm channel when the RP's own document does not publish
   *  one — a bare `did:peer` RP has no document to resolve. */
  mediatorDid: string;
  /** Capability tags to request on the issued session. The RP decides what it
   *  grants, and the issued scope MAY be narrower than this. Omit to take
   *  whatever the RP's default is for this DID. */
  scope?: string[];
}

/** Parameters for `window.vtaWallet.approveSessionStepUp(...)`: approve the
 *  step-up of an existing RP session to `aal2`. The page opens the step-up
 *  itself (`auth/step-up/start/0.2`, signed by the session key its login
 *  bound) and passes what the RP answered: its signed `approve-request/0.5`,
 *  a single-use challenge bound to that session and its subject. The wallet
 *  verifies it, asks the human, and returns its signed `approve-response` —
 *  0.7, or 0.8 when `expects` names it (VTI-KEY-089); the page sends that and
 *  renews the session itself.
 *  The wallet is given no session token and contacts no one. The holder that
 *  signs is the active connection's; the page does not choose it. */
export interface ApproveSessionStepUpParams {
  /** The RP's DID — the approve-request must be signed by it, the
   *  approve-response is addressed to it, and the page's origin must be
   *  pinned to it. */
  rpDid: string;
  /** The RP's signed `approve-request/0.5`, as the page received it. */
  approveRequest: Record<string, unknown>;
  /** The approve-response versions the RP expects, when it said: the
   *  `expects` list of the hold that carried the request (type URIs or
   *  `{ typeUri }` entries), passed unchanged. Omitted: 0.7, the version every
   *  RP accepts. Naming 0.8 gets a 0.8 answer, signed for `authentication`;
   *  naming neither 0.7 nor 0.8 is refused before the human is asked. */
  expects?: unknown[];
}

/** Result of `approveSessionStepUp`: the signed approve-response, for the
 *  page to send to the RP. */
export interface ApproveSessionStepUpResult {
  approveResponse: Record<string, unknown>;
  holderDid: string;
}

/** Parameters for `window.vtaWallet.apiGet(...)` — an authenticated GET the
 *  wallet performs on the page's behalf (it has host permissions, so it
 *  isn't subject to the page's cross-origin CORS restriction). */
export interface ApiGetParams {
  /** Base URL of the API (e.g. `https://admin.webvh.storm.ws/api`). */
  baseUrl: string;
  /** Path appended to `baseUrl`, e.g. `/auth/step-up/check`. */
  path: string;
  /** Bearer token sent in the `Authorization` header. */
  accessToken: string;
}

/** Result of `apiGet`/`apiPost` — the raw status + parsed/raw body. */
export interface ApiGetResult {
  status: number;
  body: unknown;
}

/** Parameters for `window.vtaWallet.apiPost(...)` — an authenticated POST the
 *  wallet performs on the page's behalf (not subject to the page's CORS). */
export interface ApiPostParams {
  baseUrl: string;
  path: string;
  accessToken: string;
  /** JSON request body. */
  body: unknown;
}

/** Per-mediator warm-session connection state, for status display. */
export type MediatorConnectionState = "connecting" | "live" | "closed";

/** Result of `window.vtaWallet.mediatorStatus()` — the wallet's current
 *  warm mediator sessions and their connection state. Lets a demo/RP show
 *  whether the DIDComm transport is already connected. */
/** What a page learns of the wallet's mediator sessions: how many, and in
 *  what state. Not which mediators — a mediator DID names the user's agent
 *  and service provider to every granted site. */
export interface MediatorStatusResult {
  mediators: { state: MediatorConnectionState }[];
}

/** Parameters for `window.vtaWallet.signTrustTask(...)`. */
export interface SignTrustTaskParams {
  /** The unsigned Trust-Task envelope. The wallet adds an `eddsa-jcs-2022`
   *  Data Integrity proof and returns the resulting envelope as
   *  `signedEnvelope`. The caller is responsible for setting `recipient`
   *  (audience binding) before calling.
   *
   *  Default signer is the wallet's holder DID. To sign as a different
   *  principal — typically after a `vault/proxy-login` session where the
   *  RP authenticated the session as a vault entry's `principalDid` —
   *  set `asDid` and ensure `envelope.issuer === asDid`. The wallet
   *  routes via `vault/sign-trust-task/0.1` so the long-term signing
   *  key never leaves the VTA, and the proof's `verificationMethod`
   *  matches the authenticated session DID at the RP. */
  envelope: Record<string, unknown>;
  /** Optional principal DID to sign as. When set, the wallet looks up
   *  a vault entry whose `principalDid === asDid` (must be a
   *  `did-self-issued` or `didcomm-peer` entry) and asks the VTA to
   *  sign via `vault/sign-trust-task/0.1`. When omitted, the wallet
   *  signs with the holder DID (the existing default). */
  asDid?: string;
}

/** Result of `window.vtaWallet.signTrustTask(...)`. */
export interface SignTrustTaskResult {
  /** The envelope with `proof` attached. */
  signedEnvelope: Record<string, unknown>;
  /** The wallet's holder DID — the `iss`-equivalent for the proof. The
   *  caller can use this to attribute the request (matches the JWT.sub for
   *  a wallet-authenticated session). */
  holderDid: string;
}

// ── Step-up approver (`auth/step-up/approver/attest/0.1`) ───────────────────
//
// The page-facing half of the wallet's per-audience step-up approver. Each
// method takes the relying party's DID as `audience`, and the wallet serves it
// only for the relying party the page's origin is pinned to — so a page can
// neither name another community's approver (correlation) nor have one sign
// for another community. The approver key is chosen by the wallet from the
// audience; no parameter names one.

/** Parameters for `window.vtaWallet.approverIdentity(...)`. */
export interface ApproverIdentityParams {
  /** The relying party (VTC) DID. Must be the origin's pinned RP. */
  audience: string;
}

/** Result of `window.vtaWallet.approverIdentity(...)`. */
export interface ApproverIdentityResult {
  approverDid: string;
}

/** Parameters for `window.vtaWallet.approveStepUp(...)`. */
export interface ApproveStepUpParams {
  /** The inline `auth/step-up/approve-request/0.5` payload, as received. */
  request: Record<string, unknown>;
  /** The refused document's type and payload. The wallet recomputes
   *  `request.boundTo` from it and refuses on a mismatch. */
  operation: { type: string; payload: unknown };
  /** The relying party (VTC) DID. Must be the origin's pinned RP. */
  audience: string;
}

/** Parameters for `window.vtaWallet.attestApprover(...)`. Enrolment only: a
 *  `decision` statement goes through {@link ApproveDecisionParams}, which shows
 *  the action and recomputes its digest; `attestApprover` refuses any other
 *  purpose. */
export interface AttestApproverParams {
  purpose: "enrol";
  subject: string;
  audience: string;
  challenge: string;
  boundTo: string;
}

/** Parameters for `window.vtaWallet.approveDecision(...)`: the approver for
 *  `audience` vouches (attest/0.1, `purpose: decision`) for a VTC
 *  administrator's `task-consent/decision/0.2` on one action. */
export interface ApproveDecisionParams {
  /** The relying party (VTC) DID. Must be the origin's pinned RP. Becomes the
   *  statement's `audience` and `recipient`, and must be the decision's
   *  `recipient`. */
  audience: string;
  /** The administrator who signs the decision — the statement's `subject`. The
   *  decision must then be signed `asDid` this DID. */
  subject: string;
  /** The action, as `vtc/admin/actions/list/0.1` listed it. `type` and
   *  `payload` are what the wallet shows and digests; `summary` is the VTC's
   *  rendering of it (its `title`/`effect` are shown, labelled unverified). */
  action: { type: string; payload: unknown; actionId?: string; summary?: unknown };
  /** The decision being vouched for. `challenge` is the action's `challenge`
   *  for this administrator; `payloadDigest` the task-consent wire digest the
   *  decision echoes (`vta/task-consent/v1\0`, salted with `challenge`) — the
   *  wallet recomputes it from `action` and refuses on a mismatch. `reason`,
   *  when given, is shown and is the only `reason` the decision may carry. */
  decision: {
    challenge: string;
    payloadDigest: string;
    decision: "approve" | "deny";
    reason?: string;
  };
}

/** Result of `approveStepUp` / `attestApprover` / `approveDecision`: the complete signed
 *  attest/0.1 document. */
export interface ApproverStatementResult {
  statement: Record<string, unknown>;
  approverDid: string;
}

/** Result handed back to the RP page on a successful login. */
export interface LoginResult {
  accessToken: string;
  refreshToken: string;
  sessionId: string;
  /** The wallet holder DID — surfaced so the operator can ACL-grant it. */
  holderDid: string;
  /** The `did:key` the RP bound to this session. Present exactly when the
   *  login asked for one, and then always equal to it: a relying party that
   *  does not bind it fails the login. */
  sessionKey?: string;
  /** Per-phase timings (ms) of the auth flow, for the demo to display. */
  timings?: { label: string; ms: number }[];
}

/** provider → content (page world → content world). */
export interface InpageRequest {
  source: typeof INPAGE_SOURCE;
  id: string;
  method: BridgeMethod;
  params:
    | LoginParams
    | DidcommLoginParams
    | ApproveSessionStepUpParams
    | ApiGetParams
    | ApiPostParams
    | ProxyLoginParams
    | VaultListParams;
}

/** content → provider (content world → page world). `result` is untyped
 *  wire data — each provider method casts to its own result type. A failure
 *  always carries a `code` (`page-error.ts`, docs/page-bridge-errors.md). */
export type ContentResponse =
  | { source: typeof CONTENT_SOURCE; id: string; ok: true; result: unknown }
  | { source: typeof CONTENT_SOURCE; id: string; ok: false; error: string; code: PageErrorCode };

/** Wallet lifecycle event names broadcast from background → content
 *  script → page-world provider → dispatched as `vtawallet:<kind>`
 *  window events. RP pages opt in by listening; the wallet doesn't
 *  require any RP handler to function.
 *
 *  - `ready`     — content script just loaded (fresh page, or fresh
 *                  extension after a reload). RP can retry any
 *                  wallet calls that failed during the gap.
 *  - `unlocked`  — the operator just unlocked an encrypted wallet via
 *                  the popup. Pages that hit `WalletLockedError`
 *                  earlier can retry.
 *  - `locked`    — the operator clicked Lock or the wallet auto-
 *                  locked (browser restart). Pages should clear any
 *                  cached session expecting the wallet to sign.
 *  - `connectionchanged` — the active VTA changed (operator
 *                  switched VTAs, forgot a VTA, or onboarded a new
 *                  one). RP-pinned login state may now refer to a
 *                  different holder DID.
 *  - `disconnected` — the wallet is going away (extension reload /
 *                  uninstall). Surfaced as a best-effort signal from
 *                  the content script's `chrome.runtime.connect`
 *                  port `onDisconnect`. Not always observable. */
export type WalletEventKind =
  | "ready"
  | "unlocked"
  | "locked"
  | "connectionchanged"
  | "disconnected"
  /** A task the page proposed has been approved and a grant is ready — the page
   *  can re-submit at once instead of polling. `detail: { payloadDigest }`. */
  | "consentgranted";

/** content → provider broadcast. Re-dispatched by the provider as
 *  `window.dispatchEvent(new CustomEvent("vtawallet:" + kind, ...))`. */
export interface ContentBroadcast {
  source: typeof CONTENT_SOURCE;
  /** Distinguishes from `ContentResponse` (which has `id`). */
  kind: "event";
  event: WalletEventKind;
  /** Optional event payload — currently unused; reserved for future
   *  payloads like `{ vtaDid }` on connectionchanged. */
  detail?: Record<string, unknown>;
}

// ─── content ↔ background (chrome.runtime messaging) ───

/** background → content broadcast (not a request/response pair). The
 *  content script forwards to its page-world provider as a
 *  `ContentBroadcast` window message. */
export const RUNTIME_BROADCAST_EVENT = "vta-wallet/broadcast-event" as const;

export interface RuntimeBroadcastEvent {
  type: typeof RUNTIME_BROADCAST_EVENT;
  event: WalletEventKind;
  detail?: Record<string, unknown>;
}

/** offscreen → background: ask the background to broadcast a wallet event to
 *  pages. The inbound mediator listener lives in the offscreen document, which
 *  has no `chrome.tabs` access, so it delegates the page broadcast to the
 *  background (which owns [`broadcastWalletEvent`]). */
export const RUNTIME_EMIT_WALLET_EVENT = "vta-wallet/emit-wallet-event" as const;

export interface RuntimeEmitWalletEvent {
  type: typeof RUNTIME_EMIT_WALLET_EVENT;
  event: WalletEventKind;
  detail?: Record<string, unknown>;
}

/**
 * offscreen → the console's pages: a room watched through the wallet's own VTA
 * moved (`rooms/keys/changed/0.1`). The offscreen document has checked that the
 * transport proved the sender to be that VTA and that the payload is the
 * schema's; whether a watch was armed for it is the console's question
 * (`RoomWatcher.accept`), and a signal nobody armed is dropped there. Content
 * free: a room, a member, a host and a version — a reason to read, nothing more.
 * A listener takes it only from the offscreen document itself (`sender.url`),
 * since a content script carries this extension's id too.
 */
export const RUNTIME_ROOMS_KEYS_CHANGED = "vta-wallet/rooms-keys-changed" as const;

export interface RuntimeRoomsKeysChanged {
  type: typeof RUNTIME_ROOMS_KEYS_CHANGED;
  /** The VTA the signal came from: the one the watch was armed through. */
  vtaDid: string;
  signal: { roomId: string; member: string; host: string; latestVersion: number };
}

/** offscreen → background: raise a browser notification. An offscreen
 *  document gets `chrome.runtime` and no other extension API, so it cannot
 *  call `chrome.notifications` itself. Not page-facing: the background accepts
 *  it only from an extension page, so a site cannot put words in the wallet's
 *  mouth. */
export const RUNTIME_NOTIFY = "vta-wallet/notify" as const;

export interface RuntimeNotifyRequest {
  type: typeof RUNTIME_NOTIFY;
  title: string;
  message: string;
}

export const RUNTIME_LOGIN = "vta-wallet/login" as const;
export const RUNTIME_LOGIN_DIDCOMM = "vta-wallet/login-didcomm" as const;
export const RUNTIME_APPROVE_SESSION_STEP_UP = "vta-wallet/approve-session-step-up" as const;
export const RUNTIME_API_GET = "vta-wallet/api-get" as const;
export const RUNTIME_API_POST = "vta-wallet/api-post" as const;
export const RUNTIME_MEDIATOR_STATUS = "vta-wallet/mediator-status" as const;
export const RUNTIME_SIGN_TRUST_TASK = "vta-wallet/sign-trust-task" as const;
/** page → background: the step-up approver DID for the pinned RP. */
export const RUNTIME_APPROVER_IDENTITY = "vta-wallet/approver-identity" as const;
/** page → background: answer a bound step-up with the approver. */
export const RUNTIME_APPROVE_STEP_UP = "vta-wallet/approve-step-up" as const;
/** page → background: the approver's enrolment statement. */
export const RUNTIME_ATTEST_APPROVER = "vta-wallet/attest-approver" as const;
/** page → background: vouch for a task-consent decision with the approver. */
export const RUNTIME_APPROVE_DECISION = "vta-wallet/approve-decision" as const;
/** page → background: propose a Trust Task for the VTA to execute.
 *
 *  The generic relay. Unlike {@link RUNTIME_SIGN_TRUST_TASK}, the page supplies
 *  only a type URI and a payload — the device mints the envelope and stamps the
 *  attested origin, so the wallet never attests to a document the page wrote. */
export const RUNTIME_REQUEST_TASK = "vta-wallet/request-task" as const;

/** page → background: a site asks the holder to share identity attributes.
 *
 *  The counterpart to `requestTask`, which refuses the persona family outright
 *  — a generic "send a request to your VTA" prompt cannot tell a holder what a
 *  disclosure would reveal, and `requestTask` hands the VTA's reply to the page.
 *
 *  **What the site supplies and what it does not is the security property.**
 *  A site says who it is, why, and which claim types it wants. It does NOT say
 *  which of the holder's personas answers, or in which context — the wallet
 *  takes both from the profile entry it already holds for this origin, the same
 *  one `walletProfile` resolves. A site that could name the persona could ask a
 *  gaming site's page for the holder's work face.
 *
 *  The page never receives the preview. It receives the presentation the holder
 *  approved, or an error. */
export const RUNTIME_DISCLOSE = "vta-wallet/disclose" as const;

/** Parameters for `window.vtaWallet.disclose(...)`. */
export interface DiscloseParams {
  /** Who is asking. Becomes the disclosure's recipient and is shown to the
   *  holder. */
  verifierDid: string;
  /** Why, in the site's own words. Carried into the preview and the disclosure
   *  record, and shown to the holder — a request with a stated reason is a
   *  decision, one without is a list of fields. */
  purpose?: string;
  /** Claim types the site wants, e.g. `["name.legal", "person.birthDate"]`.
   *  Omit to ask for everything the bound profile would present, which a holder
   *  is correspondingly more likely to refuse. */
  requestedClaims?: string[];
  /** Preferred output format. The holder is shown what it discards before
   *  deciding. */
  renderer?: string;
}

/** What the holder approved — the presentation, never the underlying values. */
export type DiscloseResult = Record<string, unknown>;

export interface RuntimeDiscloseRequest {
  type: typeof RUNTIME_DISCLOSE;
  params: DiscloseParams;
  origin: string;
}

export type RuntimeDiscloseResponse =
  | { ok: true; result: DiscloseResult }
  | { ok: false; error: string };

/** page → background: which persona this site knows the user as.
 *
 *  Resolve-or-bind, and it mints nothing. An RP whose challenge is bound to the
 *  persona DID — the shape both `did-hosting` and `vtc-service` use — needs the
 *  DID *before* it can ask for a nonce, so it cannot get there through
 *  `proxyLogin` alone. The alternative it had was `vaultList()`, which
 *  enumerates the user's whole vault to the site to answer a question about one
 *  entry. This answers that question and only that one. */
export const RUNTIME_WALLET_PROFILE = "vta-wallet/wallet-profile" as const;

export const RUNTIME_CONSENT_RESULT = "vta-wallet/consent-result" as const;
/** offscreen → background: an inbound, executor-signed `task-consent/request`
 *  needs a human. Unlike the generic login consent prompt, the surface renders
 *  executor-authored effects, it is never short-circuited by origin trust (an
 *  enrolled executor is asking, not a site), and its approval is single-use so
 *  there is nothing to remember. */
export const RUNTIME_TASK_CONSENT = "vta-wallet/task-consent" as const;

/** Port the offscreen document opens before asking for a consent prompt.
 *
 *  `chrome.runtime.sendMessage` from an offscreen document does not dependably
 *  START a terminated MV3 service worker, so the ask can resolve nowhere and
 *  hang with nothing thrown. `connect` does start it, and holding the port open
 *  keeps it alive across a decision that waits on a human. */
export const CONSENT_KEEPALIVE_PORT = "pnm/consent-keepalive" as const;
/** offscreen → background: a step-up approve-request has VERIFIED and the
 *  human must now decide. Fired mid-flow — after `verifyStepUpApproveRequest`
 *  passed on the approve-request the page handed in, before anything is
 *  signed — so the prompt can render the `reason` from *inside* the signed
 *  document (spec: "consumers MUST verify the proof BEFORE surfacing the
 *  reason"). Reply via sendResponse is a [`RuntimeStepUpConsentResponse`];
 *  anything but `approved: true` means nothing is signed. */
export const RUNTIME_STEP_UP_CONSENT = "vta-wallet/step-up-consent" as const;
/** confirm popup → background → offscreen: resolve + verify an RP DID so the
 *  consent prompt can render a verification badge. Reply via sendResponse is a
 *  [`VerifyDidResult`]. */
export const RUNTIME_VERIFY_RP_DID = "vta-wallet/verify-rp-did" as const;

/** popup → background → offscreen: flush the WebAuthn-PRF
 *  derived key cache. The next holder-load that needs the key
 *  re-prompts the operator for their authenticator. */
export const RUNTIME_LOCK_WALLET = "vta-wallet/lock-wallet" as const;

export interface RuntimeLockWalletRequest {
  type: typeof RUNTIME_LOCK_WALLET;
}

export interface RuntimeLockWalletResponse {
  ok: boolean;
  error?: string;
}

/** content → background: perform a REST SIOPv2 login for the calling page. */
export interface RuntimeLoginRequest {
  type: typeof RUNTIME_LOGIN;
  params: LoginParams;
  /** The RP page's origin — shown in the consent prompt, never trusted as auth. */
  origin: string;
}

/** content → background: perform a DIDComm login for the calling page. */
export interface RuntimeLoginDidcommRequest {
  type: typeof RUNTIME_LOGIN_DIDCOMM;
  params: DidcommLoginParams;
  origin: string;
}

/** content → background: approve a session step-up for the calling page. */
export interface RuntimeApproveSessionStepUpRequest {
  type: typeof RUNTIME_APPROVE_SESSION_STEP_UP;
  params: ApproveSessionStepUpParams;
  origin: string;
}

/** background → content for an `approveSessionStepUp` (sendResponse). */
export type RuntimeApproveSessionStepUpResponse =
  | { ok: true; result: ApproveSessionStepUpResult }
  | { ok: false; error: string; code?: PageErrorCode };

/** content → background: an authenticated GET proxied through the wallet. */
export interface RuntimeApiGetRequest {
  type: typeof RUNTIME_API_GET;
  params: ApiGetParams;
  origin: string;
}

/** content → background: an authenticated POST proxied through the wallet. */
export interface RuntimeApiPostRequest {
  type: typeof RUNTIME_API_POST;
  params: ApiPostParams;
  origin: string;
}

/** content → background: query the wallet's warm mediator-session status. */
export interface RuntimeMediatorStatusRequest {
  type: typeof RUNTIME_MEDIATOR_STATUS;
}

/** background → content for `mediatorStatus` (sendResponse). */
export type RuntimeMediatorStatusResponse =
  | { ok: true; result: MediatorStatusResult }
  | { ok: false; error: string };

/** content → background: sign a Trust-Task envelope with the holder did:peer. */
export interface RuntimeSignTrustTaskRequest {
  type: typeof RUNTIME_SIGN_TRUST_TASK;
  params: SignTrustTaskParams;
  origin: string;
}

export type RuntimeSignTrustTaskResponse =
  | { ok: true; result: SignTrustTaskResult }
  | { ok: false; error: string };

export interface RuntimeApproverIdentityRequest {
  type: typeof RUNTIME_APPROVER_IDENTITY;
  params: ApproverIdentityParams;
  origin: string;
}

export type RuntimeApproverIdentityResponse =
  | { ok: true; result: ApproverIdentityResult }
  | { ok: false; error: string };

export interface RuntimeApproveStepUpRequest {
  type: typeof RUNTIME_APPROVE_STEP_UP;
  params: ApproveStepUpParams;
  origin: string;
}

export interface RuntimeAttestApproverRequest {
  type: typeof RUNTIME_ATTEST_APPROVER;
  params: AttestApproverParams;
  origin: string;
}

export interface RuntimeApproveDecisionRequest {
  type: typeof RUNTIME_APPROVE_DECISION;
  params: ApproveDecisionParams;
  origin: string;
}

export type RuntimeApproverStatementResponse =
  | { ok: true; result: ApproverStatementResult }
  | { ok: false; error: string };

/** background → content (sendResponse). */
export type RuntimeLoginResponse =
  | { ok: true; result: LoginResult }
  | { ok: false; error: string; code?: PageErrorCode };

/** background → content for an `apiGet` (sendResponse). */
export type RuntimeApiGetResponse =
  | { ok: true; result: ApiGetResult }
  | { ok: false; error: string };

/** consent window → background: the user's approve/deny decision. */
export interface RuntimeConsentResult {
  type: typeof RUNTIME_CONSENT_RESULT;
  /** Correlates with the pending consent the background is awaiting. */
  consentId: string;
  approved: boolean;
  /** When approved with the "Remember this site" box ticked, the background
   *  persists a trust record so this origin's future calls skip the popup. */
  remember?: boolean;
  /** Approver surface only: the base64url PRF output from the per-decision
   *  biometric. It unwraps the approver key for exactly one signature, so the
   *  same-browser relay can sign the decision without a pre-unlocked session.
   *  Never sent for a denial, and never cached. */
  prfOutputB64u?: string;
  /** First-use profile prompt only: the persona DID the operator picked, which
   *  the background then binds to the requesting origin as a vault entry.
   *  Approving that prompt without a selection is not a thing the surface can
   *  produce — Approve stays disabled until one is chosen — so the background
   *  treats an approval that arrives without it as a denial rather than
   *  guessing a persona on the operator's behalf. */
  selectedDid?: string;
  /** Room-share prompt only: the rows the member ticked to share with the
   *  page's origin (`data-rooms-files.md` §8.5), each `heldRoomKey` — the room
   *  and the member it is shared as. Ignored on a denial. */
  selectedRooms?: string[];
  /** Directory credential prompt only: the credential the member picked to
   *  present, one of those the prompt offered. Ignored on a denial. */
  selectedCredential?: string;
  /** Ballot prompt only: the ballot the member filled in, in the wallet's own
   *  window (`voting/ballot/cast` `Ballot`). Checked again by the background
   *  against the election before anything is built. Ignored on a denial. */
  ballot?: unknown;
  /** Reaction prompt only: the member ticked "let this portal add and remove
   *  your reactions in this room for 30 minutes". Ignored on a denial, and on
   *  any prompt that did not offer it. */
  reactionGrant?: boolean;
  /** Message or reaction prompt only: the member ticked "send messages and
   *  reactions in this room without asking while this room is open". Ignored on a
   *  denial, and on any prompt that did not offer it. */
  sessionGrant?: boolean;
  /** Invitation prompt only: text the member typed in the wallet's window —
   *  the name a speaker is shown by. Ignored on a denial. */
  answerText?: string;
}

/** confirm popup → background: resolve + verify an RP DID. */
export interface RuntimeVerifyRpDidRequest {
  type: typeof RUNTIME_VERIFY_RP_DID;
  did: string;
}

/** Result the popup renders as a verification badge. Mirrors the core
 *  `VerifyDidResult` shape but inlined here so the bridge protocol does not
 *  depend on `@openvtc/pnm-core` types directly. */
export interface VerifyRpDidResult {
  did: string;
  method: "webvh" | "webs" | "scid" | "peer" | "key" | "unknown";
  resolved: boolean;
  domain?: string;
  error?: string;
  /** The resolved document's `alsoKnownAs`, verbatim. The only authoritative
   *  source for the agent names this DID claims — a name shown without
   *  checking it against this is an unverified peer assertion. Relayed
   *  unparsed; `agent-name.ts` decides which entries are names. */
  alsoKnownAs?: string[];
}

export type RuntimeVerifyRpDidResponse =
  | { ok: true; result: VerifyRpDidResult }
  | { ok: false; error: string };

// ─── Onboarding (popup → background → offscreen) ───
// Connect the wallet to a VTA via the ephemeral-did:key → swap-acl flow:
// PREPARE resolves the VTA's transports + mints an ephemeral did:key the
// operator grants; CONNECT authenticates as that ephemeral and swaps the ACL
// entry onto the wallet's holder did:peer.

/** popup → background: turn an agent name (`example.com/@alice`) into the DID
 *  it names, verified against that DID's own `alsoKnownAs`. Needs a host grant
 *  for the name's host first — reading a cross-origin redirect's `Location`
 *  requires it. */
/** UI → background: is the approver minted, and is its inbox actually live?
 *
 *  "Minted" is a stored fact; "running" is in-memory state in the offscreen
 *  document that MV3 can discard at any moment. The UI must ask rather than
 *  remember, or it will keep offering "Start approving" for a session that is
 *  already up — or worse, claim one is running after the worker was evicted. */
export const RUNTIME_APPROVER_STATE = "vta-wallet/approver-state" as const;

export interface ApproverStateView {
  /** An approver identity exists for the active VTA. */
  minted: boolean;
  /** Its inbox session is open, so it can receive approval requests now. */
  running: boolean;
  approverDid?: string;
}

export type RuntimeApproverStateResponse =
  | { ok: true; result: ApproverStateView }
  | { ok: false; error: string };

export const RUNTIME_RESOLVE_AGENT_NAME = "vta-wallet/resolve-agent-name" as const;

export interface RuntimeResolveAgentNameRequest {
  type: typeof RUNTIME_RESOLVE_AGENT_NAME;
  name: string;
}

export type RuntimeResolveAgentNameResponse =
  | { ok: true; result: { did: string; name: string } }
  | { ok: false; error: string; code?: string };

export const RUNTIME_ONBOARD_PREPARE = "vta-wallet/onboard-prepare" as const;
export const RUNTIME_ONBOARD_CONNECT = "vta-wallet/onboard-connect" as const;
export const RUNTIME_HOLDER_STATE = "vta-wallet/holder-state" as const;

/** popup → background: resolve a VTA DID + mint the ephemeral to be granted. */
export interface RuntimeOnboardPrepareRequest {
  type: typeof RUNTIME_ONBOARD_PREPARE;
  vtaDid: string;
  /** What this wallet is being set up to do at the agent, which decides the
   *  grant command `prepare` prints. `"unrestricted"` omits `--contexts` (an
   *  admin with an empty context list *is* the super-admin shape);
   *  `"context"` names {@link context}. See `grant-command.ts` for why the
   *  two are one decision. */
  adminScope: AdminScope;
  /** The context a `"context"`-scoped grant is scoped to.
   *
   *  Required for that scope and unused for `"unrestricted"`, where the grant
   *  names no context and the wallet's home context is chosen afterwards —
   *  from the list the authorised ephemeral can then read. */
  context?: string;
  /** Ask for `persona-holder` on a `"context"` grant. Always granted for
   *  `"unrestricted"`; see `grant-command.ts`. */
  personaHolder?: boolean;
}

export interface OnboardPrepareResult {
  /** The ephemeral did:key the operator must grant. */
  ephemeralDid: string;
  /** The verbatim command the operator should run to grant it. */
  command: string;
  /** The VTA's mediator DID, if it advertises DIDComm. */
  mediatorDid?: string;
  /** The mediator the VTA is a TSP account on, if it advertises TSP. */
  tspMediatorDid?: string;
  /** The VTA's REST base URL, if it advertises REST. */
  restBaseUrl?: string;
}

export type RuntimeOnboardPrepareResponse =
  | { ok: true; result: OnboardPrepareResult }
  | { ok: false; error: string };

/** popup → background: finish onboarding — connect as the granted ephemeral,
 *  run the provision-integration flow, and adopt the VTA-minted DID as the
 *  wallet's v4 holder identity. */
export interface RuntimeOnboardConnectRequest {
  type: typeof RUNTIME_ONBOARD_CONNECT;
  /** The context this wallet will live in — where the VTA mints its admin
   *  DID and where the wallet keeps its own configuration.
   *
   *  **Required**, in both admin scopes. It used to be optional, so the
   *  wallet could let the VTA's inference rules pick; the reply does not have
   *  to name what they picked, so onboarding could finish without the wallet
   *  knowing where its own configuration had landed. Naming it also makes
   *  `provision/integration:contextRequired` unreachable — inference never
   *  runs — which is why the picker that recovered from it is gone. */
  context: string;
  /** When `true`, the wallet asks the VTA to create {@link context} inline if
   *  it does not yet exist. Requires the ephemeral's grant to be
   *  unrestricted; the VTA's context-create gate refuses everything below. */
  createIfMissing?: boolean;
  /** How wide the ACL entry the VTA writes for the minted admin should be.
   *
   *  Must match the grant the operator ran — an ephemeral scoped to one
   *  context cannot confer an unrestricted admin, and the VTA refuses with
   *  `forbidden` rather than narrowing it. */
  adminScope: AdminScope;
  /**
   * Operator-supplied mediator, used only when the VTA published none of its
   * own.
   *
   * `provision-integration` is DIDComm-only, so onboarding needs a mediator
   * to route through. A `did:webvh` VTA normally declares one and it is
   * discovered during prepare; a bare `did:peer` has no document to read, and
   * a `did:webvh` may simply omit `#vta-didcomm`. Both used to be a dead end
   * — `doOnboardConnect` threw and onboarding stopped, which made a supported
   * topology unreachable. The wizard now asks, and passes the answer here.
   *
   * Ignored when the VTA declared a mediator: the published record wins over
   * anything typed into the UI, so a stale or mistyped value cannot silently
   * redirect a connection that would otherwise have gone to the right place.
   */
  mediatorDid?: string;
}

/** popup → background: list the contexts the pending onboarding's ephemeral
 *  can see, so the operator picks the wallet's home context from what is
 *  actually there rather than typing a slug.
 *
 *  Only meaningful between `prepare` and `connect`: it speaks as the ephemeral
 *  the operator has just granted. Failure is not fatal — the view falls back
 *  to a text field, because an agent that cannot list its contexts can still
 *  provision into one the operator names. */
export const RUNTIME_ONBOARD_CONTEXTS = "vta-wallet/onboard-contexts" as const;

export interface RuntimeOnboardContextsRequest {
  type: typeof RUNTIME_ONBOARD_CONTEXTS;
}

export type RuntimeOnboardContextsResponse =
  | { ok: true; result: { contexts: ContextRecordView[] } }
  | { ok: false; error: string };

/** Stable code on a failed onboard-connect meaning "no mediator is known and
 *  the VTA didn't publish one — ask the operator, then retry with
 *  `mediatorDid`". Matched on directly, never by parsing the message (R3.7). */
export const MEDIATOR_REQUIRED = "wallet/mediator-required";

/** Stable code meaning "this wallet has no inbox mediator configured, so
 *  nothing can be pushed to it". Distinct from `MEDIATOR_REQUIRED`, which is
 *  about the mediator an *onboarding* needs to route through: this one is
 *  about an agent's inbox on this wallet, and it is reachable only for an
 *  agent that advertised no relay or whose entry was cleared by hand. Matched on
 *  directly, never by parsing the message (R3.7). */
export const INBOX_NOT_CONFIGURED = "wallet/inbox-not-configured";

/** offscreen → any listener: onboarding reached a new phase.
 *
 *  Fire-and-forget, emitted while `OFFSCREEN_ONBOARD_CONNECT` is still
 *  awaiting its response. Connect does four round trips and can take many
 *  seconds; without this the UI can only show an unchanging "Connecting…",
 *  which is indistinguishable from a hang. */
export const RUNTIME_ONBOARD_PROGRESS = "vta-wallet/onboard-progress";

/**
 * Phases of `doOnboardConnect`, in order.
 *
 * Codes, not sentences: the wording belongs to the view, and the offscreen
 * document has no business deciding how a step reads to a person (R3.7). The
 * UI maps these to copy and to an ordered checklist.
 */
export type OnboardStage =
  | "resolving-agent"
  | "connecting-mediator"
  | "provisioning"
  | "installing-identity";

/** Declared order, so the UI can render steps ahead of the current one
 *  instead of revealing them one at a time — seeing what remains is most of
 *  the reassurance a progress display provides. */
export const ONBOARD_STAGES: OnboardStage[] = [
  "resolving-agent",
  "connecting-mediator",
  "provisioning",
  "installing-identity",
];

export interface RuntimeOnboardProgressMessage {
  type: typeof RUNTIME_ONBOARD_PROGRESS;
  stage: OnboardStage;
}

export interface OnboardConnectResult {
  /** The wallet's holder DID the ACL entry was swapped onto. */
  holderDid: string;
  /** The role the new entry carries (inherited from the ephemeral grant). */
  role: string;
  /** The context the admin was provisioned into, as the **agent reported it**
   *  — the wallet's home context from here on. */
  context: string;
  /** The scope of the ACL entry the agent actually wrote.
   *
   *  What was done, not what was asked for: an agent that predates
   *  `adminScope` ignores an `"unrestricted"` ask and writes a
   *  context-scoped entry while replying success. A wallet that stored its
   *  own request would then show a console the holder cannot drive. */
  adminScope: AdminScope;
  /** `true` when the holder Ed25519 seed was persisted under PRF-derived
   *  AES-GCM (the new default for fresh installs). `false` when the
   *  wallet fell back to plaintext storage — either because the
   *  operator opted out via the settings page, or because the PRF
   *  wrap declined (no platform support / operator dismissed the
   *  authenticator prompt). The popup surfaces the distinction so an
   *  unexpected fallback doesn't go unnoticed. */
  secretEncrypted: boolean;
}

export type RuntimeOnboardConnectResponse =
  | { ok: true; result: OnboardConnectResult }
  | {
      ok: false;
      error: string;
      /** When the failure was a DIDComm problem-report from the VTA, the
       *  structured code (e.g. `provision/integration:contextRequired`).
       *  The popup branches on this to surface recovery UX — picker
       *  dialogs, retry hints — rather than just dumping the message.
       *
       *  **Carried verbatim.** This crosses an extension message-passing
       *  boundary (offscreen -> background -> popup), and a hop that
       *  rewrote it would be deciding what the code means on behalf of
       *  the surface that has to act on it. */
      code?: string;
      /** Problem-report `args` payload. Task-specific structure. For
       *  `contextRequired` this is the candidates list the operator
       *  picks from. */
      candidates?: string[];
    };

/** popup → background: inspect the wallet's persisted holder state.
 *
 *  Used by the popup on mount to decide which view to show — a v3 record
 *  (pre-M2C identity migration) needs to be flagged so the operator
 *  re-onboards rather than landing in a half-broken connected view. */
export interface RuntimeHolderStateRequest {
  type: typeof RUNTIME_HOLDER_STATE;
}

/** Mirror of `holderIdentityState` from @openvtc/pnm-core. For v4 records the
 *  `wrapAlgorithm` field tells the popup whether the holder secret is
 *  encrypted at rest — `"passthrough"` means plaintext, anything else
 *  (currently only `"webauthn-prf-aes-gcm"`) means the popup needs to
 *  run an unlock ceremony before offscreen ops can load the holder. */
export type HolderStateInfo =
  | { kind: "none" }
  | { kind: "v3"; did: string }
  | { kind: "v4"; did: string; vtaDid: string; wrapAlgorithm: string };

/** popup → background: pipe a freshly-derived PRF output to offscreen
 *  so the AES key lands in offscreen's `cachedKey` slot. After this,
 *  subsequent `loadHolder` calls in offscreen succeed without
 *  prompting the operator.
 *
 *  Architectural reason: `navigator.credentials.get` requires a
 *  visible, focused context with a live user gesture. The popup
 *  has both during the unlock-button click; offscreen is hidden,
 *  so credentials.get from there hangs forever. The popup runs the
 *  ceremony locally + relays the result via this bridge message. */
export const RUNTIME_UNLOCK_PRF = "vta-wallet/unlock-prf" as const;

export interface RuntimeUnlockPrfRequest {
  type: typeof RUNTIME_UNLOCK_PRF;
  /** Raw PRF output from the popup's `navigator.credentials.get`
   *  assertion, encoded as base64url-no-pad.
   *
   *  `chrome.runtime.sendMessage` serialises payloads as JSON, which
   *  turns a `Uint8Array` into `{ "0": n, "1": n, … }` on the
   *  receiving side — an `instanceof Uint8Array` check fails there.
   *  Encoding to base64url on the wire dodges the round-trip mangling
   *  and keeps the payload compact (~44 chars for the typical 32-byte
   *  PRF output). The offscreen handler decodes back to Uint8Array
   *  before feeding `WebAuthnPrfSecretWrap.seedCachedKeyFromPrfOutput`.
   *
   *  Sensitive — they're the AES key root for this session. See
   *  `WebAuthnPrfSecretWrap.seedCachedKeyFromPrfOutput` for the
   *  trust-boundary analysis. */
  prfOutputB64u: string;
}

export type RuntimeUnlockPrfResponse =
  | { ok: true }
  | { ok: false; error: string };

/** popup → background: unlock the **approver** identity for a VTA and bring up
 *  its inbox session. Same popup-runs-WebAuthn / offscreen-holds-the-key split
 *  as `RUNTIME_UNLOCK_PRF`, but for the approver key (its own KEK domain) and
 *  scoped to one VTA. After this, the approver receives `task-consent/request`s
 *  addressed to its DID and can sign decisions. */
export const RUNTIME_UNLOCK_APPROVER = "vta-wallet/unlock-approver" as const;

export interface RuntimeUnlockApproverRequest {
  type: typeof RUNTIME_UNLOCK_APPROVER;
  /** base64url PRF output from the popup's assertion (see `prfOutputB64u`
   *  on `RuntimeUnlockPrfRequest` for the encoding/trust rationale). */
  prfOutputB64u: string;
  /** The VTA whose approver identity to unlock. */
  vtaDid: string;
}

export type RuntimeUnlockApproverResponse =
  | { ok: true; approverDid: string }
  | { ok: false; error: string };

/** popup → background: query whether the wallet is currently locked.
 *
 *  The "locked" state is only meaningful for v4 records wrapped under
 *  PRF; a passthrough record never needs an unlock. Response shape:
 *
 *    `encrypted: false` → wallet is plaintext; no unlock needed
 *    `encrypted: true, unlocked: false` → operator must run the
 *       unlock ceremony before ops will work
 *    `encrypted: true, unlocked: true` → cached key in offscreen,
 *       ops work
 *
 *  The popup uses this on mount to decide whether to render the
 *  UnlockView. */
export const RUNTIME_WALLET_LOCK_STATE = "vta-wallet/lock-state" as const;

export interface RuntimeWalletLockStateRequest {
  type: typeof RUNTIME_WALLET_LOCK_STATE;
  /** Which VTA's record to inspect. Optional — when absent, returns
   *  the aggregate ("any v4 record exists" mode), used by the popup
   *  before an active VTA is known. Multi-VTA: pass the active
   *  vtaDid so the UnlockView correctly fires when THE active
   *  record is PRF-wrapped. */
  vtaDid?: string;
}

export type RuntimeWalletLockStateResponse =
  | { ok: true; result: { encrypted: boolean; unlocked: boolean } }
  | { ok: false; error: string };

/** popup → background: re-resolve the VTA's currently-advertised
 *  transports (REST `#vta-rest` + DIDComm `#vta-didcomm`) by re-fetching
 *  the DID document.
 *
 *  Onboarding bakes `restBaseUrl` + `mediatorDid` into the persisted
 *  `connection` slot once at first connect. A VTA that later disables
 *  one transport (`pnm services rest disable` / `services didcomm
 *  disable`) leaves the plugin's cached endpoint stale — subsequent
 *  ops keep trying the dead path. The popup calls this on mount /
 *  connection-change so the cached transports stay aligned with what
 *  the VTA currently advertises.
 *
 *  Returns whichever of REST / DIDComm the document carries (possibly
 *  both, possibly one, possibly neither — in the last case the wallet
 *  surfaces a clear error rather than silently doing nothing). The
 *  popup compares against the persisted connection and updates the
 *  zustand slot when they drift. */
/** popup → background: delete the holder record for a specific VTA
 *  from IndexedDB. Companion to the connection store's `forgetVta`
 *  action: forgetVta removes the entry from the persisted connection
 *  map, but the v4 holder record (the encrypted Ed25519 seed + DID +
 *  vtaUrl) lives in IndexedDB, which the popup can't reach from the
 *  visible context — it's offscreen-owned. This bridge call routes
 *  the delete through. */
export const RUNTIME_FORGET_HOLDER_RECORD = "vta-wallet/forget-holder-record" as const;

export interface RuntimeForgetHolderRecordRequest {
  type: typeof RUNTIME_FORGET_HOLDER_RECORD;
  vtaDid: string;
}

export type RuntimeForgetHolderRecordResponse =
  | { ok: true }
  | { ok: false; error: string };

/** popup/options → background: re-open the inbound mediator sessions.
 *
 *  Sent after the inbox mediator is changed by hand. The background's inbound
 *  reconcile otherwise runs only on boot and on a connection-store change, so
 *  a wallet whose operator moved its inbox would go on listening at the old
 *  relay — or, from an unset inbox, at nothing — until the next browser
 *  restart, with the settings page reporting success over it. */
export const RUNTIME_RESTART_INBOX = "vta-wallet/restart-inbox" as const;

export interface RuntimeRestartInboxRequest {
  type: typeof RUNTIME_RESTART_INBOX;
}

export type RuntimeRestartInboxResponse = { ok: true } | { ok: false; error: string };

export const RUNTIME_REFRESH_VTA_TRANSPORTS = "vta-wallet/refresh-vta-transports" as const;

export interface RuntimeRefreshVtaTransportsRequest {
  type: typeof RUNTIME_REFRESH_VTA_TRANSPORTS;
  vtaDid: string;
}

export interface VtaTransportsView {
  /** REST base URL, present iff the VTA's DID doc carries a
   *  `#vta-rest` service entry. */
  restBaseUrl?: string;
  /** Mediator DID, present iff the VTA's DID doc carries a
   *  `#vta-didcomm` (or generic `DIDCommMessaging`) service entry. */
  mediatorDid?: string;
  /** Mediator DID, present iff the VTA's DID doc carries a `#tsp`
   *  (`TSPTransport`) service entry. */
  tspMediatorDid?: string;
}

export type RuntimeRefreshVtaTransportsResponse =
  | { ok: true; result: VtaTransportsView }
  | { ok: false; error: string };

/** popup → background: list the contexts the wallet's holder has
 *  access to at the connected VTA. Used by the AddEntryForm to
 *  populate the context dropdown with the real list (not just the
 *  contexts already seen on loaded vault entries). */
export const RUNTIME_LIST_CONTEXTS = "vta-wallet/list-contexts" as const;

export interface RuntimeListContextsRequest {
  type: typeof RUNTIME_LIST_CONTEXTS;
}

/** One context record as surfaced to the popup. Subset of
 *  `vta-sdk::protocols::context_management::CreateContextResultBody`
 *  — the popup only needs `id` + `name` to render the dropdown, so
 *  the bridge stays minimal. */
export interface ContextRecordView {
  id: string;
  name: string;
}

export type RuntimeListContextsResponse =
  | { ok: true; result: { contexts: ContextRecordView[] } }
  | { ok: false; error: string };

/** popup → background: create a new context at the connected VTA.
 *  Requires the wallet's holder to be a super-admin; context-admins
 *  surface as Forbidden. Used by AddEntryForm's "+ New context…"
 *  inline-create path. */
export const RUNTIME_CREATE_CONTEXT = "vta-wallet/create-context" as const;

export interface RuntimeCreateContextRequest {
  type: typeof RUNTIME_CREATE_CONTEXT;
  /** Context id — the short slug operators reference (e.g. `work`). */
  id: string;
  /** Human-readable name. Defaults to `id` if omitted. */
  name?: string;
  /** Optional free-form description. */
  description?: string;
}

export type RuntimeCreateContextResponse =
  | { ok: true; result: ContextRecordView }
  | { ok: false; error: string };

/** popup → background: list the webvh DIDs the connected VTA hosts in a
 *  context. Used by AddEntryForm's `did-self-issued` flow to populate the
 *  Persona-DID dropdown — these are the personas the VTA can mint a SIOP
 *  id_token AS (it holds their signing keys). */
export const RUNTIME_LIST_DIDS = "vta-wallet/list-dids" as const;

export interface RuntimeListDidsRequest {
  type: typeof RUNTIME_LIST_DIDS;
  /** Restrict to one context. Omit for every DID the holder can see. */
  contextId?: string;
}

/** One hosted DID as surfaced to the popup. Subset of
 *  `vta-sdk::webvh::WebvhDidRecord` — the dropdown only needs the DID
 *  and its context. */
export interface DidRecordView {
  did: string;
  contextId: string;
  /** The VTA's id for the key it signs with as this DID (`vta/dids/list`'s
   *  `signingKeyId`), when it has one. */
  signingKeyId?: string;
}

export type RuntimeListDidsResponse =
  | { ok: true; result: { dids: DidRecordView[] } }
  | { ok: false; error: string };

/** popup → background: resolve a DID and surface plausible signing
 *  verification-method ids. Used by AddEntryForm's `did-self-issued`
 *  flow to auto-fill `signingKeyId` from `principalDid`.
 *
 *  did:key is derived locally (lexical); did:peer / did:webvh / did:web
 *  resolve through the wallet's DID resolver. Multi-key DIDs return
 *  every candidate; the popup shows a picker when `candidates.length > 1`. */
export const RUNTIME_DERIVE_SIGNING_KEY_ID = "vta-wallet/derive-signing-key-id" as const;

export interface RuntimeDeriveSigningKeyIdRequest {
  type: typeof RUNTIME_DERIVE_SIGNING_KEY_ID;
  /** Principal DID to resolve. */
  did: string;
}

export type RuntimeDeriveSigningKeyIdResponse =
  | {
      ok: true;
      result: {
        did: string;
        /** Empty when resolution failed — `error` carries the reason. */
        candidates: string[];
        error?: string;
      };
    }
  | { ok: false; error: string };

export type RuntimeHolderStateResponse =
  | { ok: true; result: HolderStateInfo }
  | { ok: false; error: string };

// ─── Vault (popup → background → offscreen) ───
// M1 read-only surface: enumerate the connected VTA's vault entries (metadata
// only — no secret material). Authenticates via the same /auth/challenge +
// authcrypt /auth/ flow the onboarding swap uses, then POSTs the canonical
// vault/list/0.4 Trust Task envelope to the VTA dispatcher.

export const RUNTIME_VAULT_LIST = "vta-wallet/vault-list" as const;

export interface RuntimeVaultListRequest {
  type: typeof RUNTIME_VAULT_LIST;
  /** AND-combined filters; omit fields to broaden the result set. */
  filter?: VaultListFilter;
}

/** Metadata view of a vault entry. Mirrors `@openvtc/pnm-core`'s `VaultEntry` type;
 *  duplicated here to avoid pulling the core package into the bridge protocol
 *  declarations (it's transport metadata, not behaviour). */
export interface VaultEntryView {
  id: string;
  contextId: string;
  targets: Array<
    | { kind: "webOrigin"; origin: string }
    | { kind: "did"; did: string }
    | { kind: "iosApp"; bundleId: string; teamId?: string }
    | { kind: "androidApp"; packageName: string; sha256CertFingerprints: string[] }
  >;
  label: string;
  secretKind: string;
  tags?: string[];
  notes?: string;
  favicon?: string;
  expiresAt?: string;
  breachedAt?: string;
  createdAt: string;
  updatedAt: string;
  lastUsedAt?: string;
  version: number;
  /** Cached DID the entry acts AS for DID-shaped flows. Mirrors the
   *  `did` field of `did-self-issued` / `didcomm-peer` secrets;
   *  absent for kinds without a DID concept. Maintainer-derived. */
  principalDid?: string;
}

export interface VaultListFilter {
  contextId?: string;
  targetOriginPrefix?: string;
  targetDid?: string;
  targetIosBundleId?: string;
  targetAndroidPackage?: string;
  secretKind?: string;
  tag?: string;
  usedSince?: string;
  neverUsed?: boolean;
  expiresBefore?: string;
  breached?: boolean;
  /** vault/list/0.4's page size (`pageSize` through 0.3). */
  limit?: number;
}

export interface VaultListResultView {
  entries: VaultEntryView[];
  truncated: boolean;
}

export type RuntimeVaultListResponse =
  | { ok: true; result: VaultListResultView }
  | { ok: false; error: string };

// ─── Transport health (popup → background → offscreen) ───
//
// What the last session build actually observed per transport, so the UI can
// name the transport carrying traffic instead of the one the DID document
// advertises. The two differ whenever a mediator is unreachable or refuses
// the extension's origin, which is precisely when a person goes looking.
//
// Deliberately NOT in `PAGE_FACING_RUNTIME_TYPES`: which of a user's
// transports are working is wallet diagnostics, not something an RP page has
// any business enumerating. The page-facing `mediatorStatus` stays as it was.

export const RUNTIME_TRANSPORT_HEALTH = "vta-wallet/transport-health" as const;

export interface RuntimeTransportHealthRequest {
  type: typeof RUNTIME_TRANSPORT_HEALTH;
}

/** Mirrors `TransportObservation` in `transports.ts`; duplicated here for the
 *  same reason `VaultEntryView` is — this file stays import-free so the
 *  content script can bundle it as a classic script. The two are checked
 *  against each other by assignability wherever a value crosses this
 *  boundary, so a drift breaks the build rather than the UI. */
export interface TransportObservationView {
  state: "unknown" | "up" | "down";
  /** A `TRANSPORT_DIAGNOSIS` code when `state` is `"down"`. */
  code?: string;
  detail?: string;
}

export interface TransportHealthView {
  TSP?: TransportObservationView;
  DIDComm?: TransportObservationView;
  REST?: TransportObservationView;
}

/** One warm mediator session, as the offscreen document sees it. `isInbox`
 *  marks the wallet's own listening session — the one whose death means
 *  nothing pushed to this wallet arrives, consent prompts included. */
export interface InboxSessionView {
  vtaDid: string;
  mediatorDid: string;
  state: "connecting" | "live" | "closed";
  isInbox: boolean;
}

export interface TransportHealthResult {
  /** Keyed by VTA DID. A VTA with no entry has had no session built yet —
   *  which is "nothing observed", not "nothing works". */
  byVta: { [vtaDid: string]: TransportHealthView };
  /** Every warm mediator session. Empty means none has been opened. */
  sessions: InboxSessionView[];
}

// ─── Connection self-test (popup → background → offscreen) ───
//
// Runs the chain a wallet actually depends on and says which link is broken,
// in a form that can be pasted to whoever operates the service — which, for
// the failure this was built for (a mediator refusing the extension's
// origin), is someone other than the person reading it.

export const RUNTIME_RUN_DIAGNOSTICS = "vta-wallet/run-diagnostics" as const;

export interface RuntimeRunDiagnosticsRequest {
  type: typeof RUNTIME_RUN_DIAGNOSTICS;
  vtaDid: string;
}

/** `"pass"` = verified working. `"fail"` = verified broken. `"warn"` = works
 *  but something is worth knowing. `"skip"` = not applicable (a transport
 *  this agent does not advertise), which is not a failure. */
export type DiagnosticStatus = "pass" | "fail" | "warn" | "skip";

export interface DiagnosticCheck {
  /** Stable id, so a report can be diffed across runs. */
  id: string;
  label: string;
  status: DiagnosticStatus;
  detail: string;
  /** A `TRANSPORT_DIAGNOSIS` code where one applies. */
  code?: string;
  /** What to change, aimed at whoever operates the service. */
  remediation?: string;
}

export interface DiagnosticsReport {
  vtaDid: string;
  /** This extension's origin — the string an operator has to allowlist. */
  extensionOrigin: string;
  generatedAt: string;
  checks: DiagnosticCheck[];
}

export type RuntimeRunDiagnosticsResponse =
  | { ok: true; result: DiagnosticsReport }
  | { ok: false; error: string };

export type RuntimeTransportHealthResponse =
  | { ok: true; result: TransportHealthResult }
  | { ok: false; error: string };

// ─── Vault write surface (M2A.5) — upsert, delete, release ───
//
// Same active-connection lookup as RUNTIME_VAULT_LIST. The popup
// constructs the request shape; the offscreen handler resolves the VTA's
// keyAgreement + loads the holder identity (the secret-sealing primitives
// need the holder's private X25519, which lives only in offscreen).

export const RUNTIME_VAULT_UPSERT = "vta-wallet/vault-upsert" as const;
export const RUNTIME_VAULT_DELETE = "vta-wallet/vault-delete" as const;
export const RUNTIME_VAULT_RELEASE = "vta-wallet/vault-release" as const;
/** popup → background: vault/proxy-login/0.1. The VTA mints a
 *  short-lived session (a SIOP id_token, carried as an `Authorization`
 *  header) on the holder's behalf; the long-term secret never leaves
 *  the VTA. */
export const RUNTIME_VAULT_PROXY_LOGIN = "vta-wallet/vault-proxy-login" as const;
/** content-script (relayed from page world) → background: same op as
 *  the popup's `RUNTIME_VAULT_PROXY_LOGIN`, but the request arrives
 *  wrapped in `{ params }` per the page-bridge convention. The
 *  background unwraps and reuses the popup's offscreen pipeline. The
 *  page-initiated entry-point exists so an RP page can call
 *  `window.vtaWallet.proxyLogin(...)` directly for VTA-proxied SIOP
 *  flows (M2B.4). */
export const RUNTIME_VAULT_PROXY_LOGIN_PAGE =
  "vta-wallet/vault-proxy-login-page" as const;
/** content-script (relayed from page world) → background: enumerate
 *  vault entries via `vault/list/0.4`. Same op as the popup's
 *  `RUNTIME_VAULT_LIST`, but the request arrives wrapped in
 *  `{ params }` per the page-bridge convention. M2B.4 surfaces this
 *  to RP pages so they can discover did-self-issued entries pinned to
 *  their DID before driving a proxy-login. No client-side origin
 *  pinning is enforced today — same trust model as the existing
 *  `window.vtaWallet.login()`; origin-pinned filtering lands with M3
 *  policy. */
export const RUNTIME_VAULT_LIST_PAGE = "vta-wallet/vault-list-page" as const;
/** Loose secret shape over the bridge — keeps the protocol decoupled
 *  from @openvtc/pnm-core's narrowed enum. Matches the canonical
 *  vault/_shared/0.1/vault-secret discriminator (`kind: didSelfIssued |
 *  passkey | oauthTokens | bearerToken | custom | ...`); the
 *  offscreen handler casts to @openvtc/pnm-core's VaultSecret at the @openvtc/pnm-core
 *  boundary. */
export interface VaultSecretView {
  kind: string;
  credentialId?: string;
  privateKey?: string;
  algorithm?: string;
  rpId?: string;
  userHandle?: string;
  /** did-self-issued / didcomm-peer: the persona DID the entry will
   *  act AS during SIOPv2 / DIDComm flows. */
  did?: string;
  /** Variant of `did` for `didcomm-peer` entries. */
  peerDid?: string;
  /** did-self-issued / didcomm-peer: id of the key the VTA uses to
   *  sign the resulting id_token / DIDComm message. Must reference a
   *  key the VTA can resolve via its keystore (typically
   *  `<did>#key-0`). */
  signingKeyId?: string;
  provider?: string;
  refreshToken?: string;
  accessToken?: string;
  accessTokenExpiresAt?: string;
  scopes?: string[];
  token?: string;
  headerName?: string;
  headerPrefix?: string;
  fields?: Array<{ name: string; value: string; hidden?: boolean; kind?: string }>;
  secureNotes?: string;
}

export interface RuntimeVaultUpsertRequest {
  type: typeof RUNTIME_VAULT_UPSERT;
  id?: string;
  expectedVersion?: number;
  contextId: string;
  targets: VaultEntryView["targets"];
  label: string;
  secretKind: string;
  tags?: string[];
  notes?: string;
  favicon?: string;
  selectors?: string[];
  customFieldNames?: string[];
  expiresAt?: string;
  secret?: VaultSecretView;
  clearFields?: Array<
    "notes" | "favicon" | "expiresAt" | "tags" | "selectors" | "customFieldNames"
  >;
}

export interface VaultUpsertResultView {
  entry: VaultEntryView;
  /** vault/upsert/0.4's `wasCreated`: true when the call created the entry. */
  wasCreated?: boolean;
}

export type RuntimeVaultUpsertResponse =
  | { ok: true; result: VaultUpsertResultView }
  | { ok: false; error: string };

export interface RuntimeVaultDeleteRequest {
  type: typeof RUNTIME_VAULT_DELETE;
  id: string;
  expectedVersion?: number;
  reason?: string;
}

export interface VaultDeleteResultView {
  id: string;
  deletedAt: string;
  graceUntil: string;
}

export type RuntimeVaultDeleteResponse =
  | { ok: true; result: VaultDeleteResultView }
  | { ok: false; error: string };

export interface RuntimeVaultReleaseRequest {
  type: typeof RUNTIME_VAULT_RELEASE;
  entryId: string;
  ttlSecondsHint?: number;
}

export interface VaultReleaseResultView {
  /** Cleartext secret bytes. Caller MUST schedule a wipe at `ttlSeconds`
   *  after receipt — popup typically uses a setTimeout. */
  secret: VaultSecretView;
  secretKind: string;
  ttlSeconds: number;
}

export type RuntimeVaultReleaseResponse =
  | { ok: true; result: VaultReleaseResultView }
  | { ok: false; error: string };

/** Loose SessionBlob shape over the bridge — keeps the protocol
 *  decoupled from @openvtc/pnm-core's narrowed types. Mirrors the canonical
 *  `vault/_shared/0.1/session-blob` schema. The offscreen handler
 *  casts to @openvtc/pnm-core's `SessionBlob` at the boundary.
 *
 *  Deliberately **no `cookies` field**, though the schema has one: the
 *  wallet holds no `cookies` permission and writes nothing to the jar,
 *  so a cookie jar it cannot use must not cross this bridge at all.
 *  `doVaultProxyLogin` (offscreen) drops it before returning. */
export interface SessionBlobView {
  sessionId: string;
  /** RFC 3339. Popup MUST schedule a wipe at this instant. */
  expiresAt: string;
  headers?: Array<{ name: string; value: string }>;
  localStorage?: Array<{ key: string; value: string }>;
  sessionStorage?: Array<{ key: string; value: string }>;
  bindOrigin?: string;
  refreshHint?: "maintainerOnly" | "on401" | "beforeExpiry";
}

export interface RuntimeVaultProxyLoginRequest {
  type: typeof RUNTIME_VAULT_PROXY_LOGIN;
  entryId: string;
  /** When the entry has multiple targets, names which one to log in
   *  against. Same loose shape as `VaultEntryView["targets"][number]`. */
  target?: VaultEntryView["targets"][number];
  /** Caller-supplied nonce — embedded verbatim by the maintainer as the
   *  SIOP id_token's `nonce` claim. The canonical use is threading the
   *  RP's `/auth/challenge` so the id_token passes the RP's nonce check.
   *  Bounded `[1, 512]` chars server-side; longer values fail
   *  validation. */
  nonce?: string;
  /** Caller-supplied TTL ceiling in seconds; capped server-side. */
  ttlSecondsHint?: number;
}

export interface VaultProxyLoginResultView {
  sessionBlob: SessionBlobView;
  sessionId: string;
  expiresAt: string;
}

export type RuntimeVaultProxyLoginResponse =
  | { ok: true; result: VaultProxyLoginResultView }
  | { ok: false; error: string };

/** Params shape the page-world provider posts to the content script
 *  for `window.vtaWallet.proxyLogin(...)`. Mirrors the popup's
 *  request body — the content script + background unwrap `params`
 *  and reuse the same offscreen pipeline.
 *  @deprecated as a page sign-in (sign-in contract C7); kept working. The
 *  popup's own use of this shape is unaffected. */
export interface ProxyLoginParams {
  /** The vault entry to log in with.
   *
   *  **Optional, and normally omitted.** When absent the wallet resolves the
   *  entry itself from the browser-attested origin, and — on a site with no
   *  persona bound yet — asks the operator which one to use and binds it.
   *
   *  A page that supplies one is naming an entry it learned from `vaultList()`,
   *  which is a consent prompt that enumerates the user's vault to the site.
   *  Omitting it is strictly better for the user: one prompt instead of two,
   *  and the site never learns what else is in the vault. */
  entryId?: string;
  target?: VaultEntryView["targets"][number];
  /** Caller-supplied nonce — typically the value the RP returned
   *  from its `/auth/challenge` endpoint, which the page threads
   *  through so the resulting SIOP id_token's `nonce` claim matches
   *  the RP's expected value. */
  nonce?: string;
  ttlSecondsHint?: number;
}

/** Page-world params for `window.vtaWallet.walletProfile(...)`. */
export interface WalletProfileParams {
  /** The relying party this is for, when the page has a DID for itself. Bound
   *  as a second target on a newly created entry so the RP's own
   *  `vaultList({ targetDid })` finds it; never used to *match* an entry, since
   *  only the origin is browser-attested. */
  target?: VaultEntryView["targets"][number];
}

export interface WalletProfileResult {
  /** The persona DID this site knows the user as — the `iss`/`sub` of any SIOP
   *  id_token minted for it, and the DID an RP binds its challenge to. */
  did: string;
  /** The vault entry backing it. Pass straight to `proxyLogin` so it does not
   *  repeat the lookup this call just did. Naming an entry the wallet handed
   *  back for this site costs nothing — the disclosure this avoids was
   *  `vaultList()` returning every *other* entry too. */
  entryId: string;
  /** True when this call bound the persona rather than finding one already
   *  bound, i.e. the operator was prompted. A page can use it to explain why
   *  the sign-in that follows may be refused until the DID is on its ACL. */
  bound: boolean;
}

export type RuntimeWalletProfileResponse =
  | { ok: true; result: WalletProfileResult }
  | { ok: false; error: string };

export interface RuntimeWalletProfileRequest {
  type: typeof RUNTIME_WALLET_PROFILE;
  params: WalletProfileParams;
  /** Origin of the calling page, captured by the content script. The entry is
   *  resolved and bound against this, never against anything the page says. */
  origin: string;
}

export interface RuntimeVaultProxyLoginPageRequest {
  type: typeof RUNTIME_VAULT_PROXY_LOGIN_PAGE;
  params: ProxyLoginParams;
  /** The origin of the page that initiated the call — captured by the
   *  content script via `window.location.origin`. The background uses
   *  this for future consent-prompt + origin-pinning checks; M2B.4
   *  records it but doesn't gate on it yet (hardening lands in M3
   *  policy alongside the rest of the policy-driven gates). */
  origin: string;
}

/** Page-world params for `window.vtaWallet.vaultList(...)`. A subset
 *  of the popup's `VaultListFilter` — the page typically wants
 *  entries pinned to a specific DID or origin. */
export interface VaultListParams {
  /** Filter to entries with at least one DID target matching. The
   *  M2B.4 demo's typical usage: a page representing
   *  `did:webvh:<rp>` asks for entries pinned to it. */
  targetDid?: string;
  /** Filter to entries with at least one web-origin target whose URI
   *  starts with this prefix. */
  targetOriginPrefix?: string;
  /** Filter to a specific secret kind (e.g. `"didSelfIssued"`). */
  secretKind?: string;
}

export interface RuntimeVaultListPageRequest {
  type: typeof RUNTIME_VAULT_LIST_PAGE;
  params: VaultListParams;
  origin: string;
}

// ─── background ↔ offscreen document ───
//
// The DIDComm login runs in an offscreen document, not the service worker:
// it resolves `did:webvh` DIDs (didwebvh-ts) and opens a mediator session,
// which need dynamic `import()` and a DOM — both forbidden in an MV3 service
// worker. Messages are tagged `target: "offscreen"` so the background's own
// runtime listener ignores them.

export const OFFSCREEN_TARGET = "offscreen" as const;
export const OFFSCREEN_DIDCOMM_LOGIN = "offscreen/didcomm-login" as const;
export const OFFSCREEN_APPROVE_SESSION_STEP_UP = "offscreen/approve-session-step-up" as const;
/** background → offscreen: flush the WebAuthn-PRF derived key
 *  cache in the offscreen JS context. Fire-and-forget. */
export const OFFSCREEN_LOCK_WALLET = "offscreen/lock-wallet" as const;
/** background → offscreen: open the persistent inbound mediator session that
 *  listens for RP-initiated confirm requests. Fire-and-forget. */
export const OFFSCREEN_START_INBOUND = "offscreen/start-inbound" as const;
/** Which agent the offscreen resolves host-named DIDs through (SEC-4045). */
export const OFFSCREEN_SET_DID_RESOLVER = "offscreen/set-did-resolver" as const;

/** The agent host-named DIDs are resolved through (`vta/dids/resolve`,
 *  SEC-4045), and what it must never be asked to resolve beside its own DID:
 *  the mediators it is reached through, from the connection record. */
export interface DidResolverVta {
  vtaDid: string;
  restBaseUrl?: string;
  mediatorDids?: string[];
}
/** background → offscreen: report the warm mediator-session status. Reply is
 *  a [`MediatorStatusResult`] via `sendResponse`. */
export const OFFSCREEN_GET_STATUS = "offscreen/get-status" as const;
/** background → offscreen: report what the last session build observed for
 *  each transport. Reply is a [`TransportHealthResult`] via `sendResponse`. */
export const OFFSCREEN_TRANSPORT_HEALTH = "offscreen/transport-health" as const;
/** background → offscreen: run the connection self-test for one VTA. Reply is
 *  a [`DiagnosticsReport`] via `sendResponse`. */
export const OFFSCREEN_RUN_DIAGNOSTICS = "offscreen/run-diagnostics" as const;
/** background → offscreen: resolve a VTA + mint the ephemeral to be granted. */
export const OFFSCREEN_ONBOARD_PREPARE = "offscreen/onboard-prepare" as const;
/** background → offscreen: connect as the granted ephemeral and run the
 *  provision-integration round-trip; on success the VTA-minted DID is
 *  persisted as the wallet's v4 holder identity. */
export const OFFSCREEN_ONBOARD_CONNECT = "offscreen/onboard-connect" as const;
/** background → offscreen: inspect the wallet's persisted holder state.
 *  Returns `{ kind: "none" | "v3" | "v4", ... }`. Used by the popup on
 *  mount to detect a pre-M2C v3 record and prompt re-onboarding. */
export const OFFSCREEN_HOLDER_STATE = "offscreen/holder-state" as const;
/** background → offscreen: seed the in-memory AES cache from a
 *  popup-derived PRF output. Body: `{ prfOutput: Uint8Array }`. */
export const OFFSCREEN_UNLOCK_PRF = "offscreen/unlock-prf" as const;

export interface OffscreenUnlockPrfRequest {
  target: typeof OFFSCREEN_TARGET;
  type: typeof OFFSCREEN_UNLOCK_PRF;
  /** Mirror of `RuntimeUnlockPrfRequest.prfOutputB64u` — base64url-
   *  no-pad of the PRF output bytes. See that field's docblock for
   *  why this goes over the wire as a string rather than a
   *  `Uint8Array`. */
  prfOutputB64u: string;
}

/** background → offscreen: unlock the approver identity for `vtaDid` from a
 *  popup-derived PRF output and start its inbox session. */
export const OFFSCREEN_APPROVER_STATE = "offscreen/approver-state" as const;
export const OFFSCREEN_UNLOCK_APPROVER = "offscreen/unlock-approver" as const;

export interface OffscreenUnlockApproverRequest {
  target: typeof OFFSCREEN_TARGET;
  type: typeof OFFSCREEN_UNLOCK_APPROVER;
  /** base64url-no-pad of the PRF output bytes (see `OffscreenUnlockPrfRequest`). */
  prfOutputB64u: string;
  vtaDid: string;
}

/** background → offscreen: delete a per-VTA holder record from
 *  IndexedDB. Mirrors `RUNTIME_FORGET_HOLDER_RECORD`. */
export const OFFSCREEN_FORGET_HOLDER_RECORD = "offscreen/forget-holder-record" as const;

export interface OffscreenForgetHolderRecordRequest {
  target: typeof OFFSCREEN_TARGET;
  type: typeof OFFSCREEN_FORGET_HOLDER_RECORD;
  vtaDid: string;
}

/** background → offscreen: query the cached-key + holder shape so
 *  the popup can decide between OnboardView / UnlockView /
 *  ConnectedView. */
export const OFFSCREEN_WALLET_LOCK_STATE = "offscreen/lock-state" as const;
/** background → offscreen: re-resolve the VTA's DID document and
 *  return its currently-advertised transports. Mirrors the
 *  `RUNTIME_REFRESH_VTA_TRANSPORTS` popup-facing message. */
export const OFFSCREEN_REFRESH_VTA_TRANSPORTS = "offscreen/refresh-vta-transports" as const;

export interface OffscreenRefreshVtaTransportsRequest {
  target: typeof OFFSCREEN_TARGET;
  type: typeof OFFSCREEN_REFRESH_VTA_TRANSPORTS;
  vtaDid: string;
}
/** background → offscreen: list contexts visible to the holder. */
export const OFFSCREEN_LIST_CONTEXTS = "offscreen/list-contexts" as const;
/** background → offscreen: list the VTA's hosted webvh DIDs, optionally
 *  scoped to one context. Backs the Persona-DID dropdown. */
export const OFFSCREEN_LIST_DIDS = "offscreen/list-dids" as const;
/** background → offscreen: create a new context (super-admin only). */
export const OFFSCREEN_CREATE_CONTEXT = "offscreen/create-context" as const;
/** background → offscreen: derive signing-key id candidates from a DID.
 *  Local for did:key; resolves over the network for did:web/did:webvh. */
export const OFFSCREEN_DERIVE_SIGNING_KEY_ID = "offscreen/derive-signing-key-id" as const;

export interface OffscreenCreateContextRequest {
  target: typeof OFFSCREEN_TARGET;
  type: typeof OFFSCREEN_CREATE_CONTEXT;
  id: string;
  name?: string;
  description?: string;
}

export interface OffscreenDeriveSigningKeyIdRequest {
  target: typeof OFFSCREEN_TARGET;
  type: typeof OFFSCREEN_DERIVE_SIGNING_KEY_ID;
  did: string;
}
/** background → offscreen: convey a push WakeHandle to the active VTA via
 *  `device/set-wake/0.1`. The handle was obtained from the gateway by the
 *  service worker (`push/register`); set-wake needs the holder identity +
 *  authcrypt, which only exist in offscreen. Reply is an
 *  `OffscreenSetWakeResponse` via sendResponse. */
export const OFFSCREEN_SET_WAKE = "offscreen/set-wake" as const;

export interface OffscreenSetWakeRequest {
  target: typeof OFFSCREEN_TARGET;
  type: typeof OFFSCREEN_SET_WAKE;
  vtaDid: string;
  restBaseUrl: string;
  /** The opaque gateway-issued handle to convey. Omit to clear the channel. */
  wakeHandle?: { gateway: string; handle: string };
  /** Advisory platform hint (device/list visibility only). */
  pushPlatform?: "apns" | "fcm" | "webpush";
  /** Advisory trigger DIDs (e.g. the device's mediator); the VTA owns the policy. */
  suggestedTriggers?: string[];
}

export interface OffscreenSetWakeResponse {
  ok: boolean;
  error?: string;
  result?: { pushCapable: boolean; triggerPolicy?: { allowedTriggers: string[] } };
}

/** background → offscreen: sign a Trust-Task envelope with the holder did:peer.
 *  Reply is a [`SignTrustTaskResult`] (or `{error}`) via sendResponse. */
export const OFFSCREEN_SIGN_TRUST_TASK = "offscreen/sign-trust-task" as const;
/** background → offscreen: the per-audience step-up approver store. One type,
 *  four operations — see {@link OffscreenStepUpApproverRequest}. */
export const OFFSCREEN_STEP_UP_APPROVER = "offscreen/step-up-approver" as const;

/**
 * - `identity`: the approver DID for `audience`, minting it if the sealing key
 *   exists (no gesture). With `prfOutputB64u`, creates the sealing key too.
 *   Replies `{ok: true, result: {approverDid}}`, or `{ok: false, code:
 *   "step-up-approver/setup-required"}` when a gesture is needed first.
 * - `check-step-up`: every check `approveStepUp` makes, before a prompt.
 *   Replies `{ok: true, result: {approverDid, boundTo}}` or a refusal.
 * - `check-decision`: every check `approveDecision` makes, before a prompt —
 *   the approver exists for the audience, `payloadDigest` is the action's.
 *   Replies `{ok: true, result: {approverDid, boundTo}}` or a refusal.
 * - `sign-step-up` / `sign-enrol` / `sign-decision`: unseal with the gesture's
 *   PRF output and sign. The checks run again here, beside the key.
 */
export type StepUpApproverOp =
  | { op: "identity"; audience: string; prfOutputB64u?: string }
  | { op: "check-step-up"; params: ApproveStepUpParams }
  | { op: "sign-step-up"; params: ApproveStepUpParams; prfOutputB64u: string }
  | { op: "sign-enrol"; params: AttestApproverParams; prfOutputB64u: string }
  | { op: "check-decision"; params: ApproveDecisionParams }
  | { op: "sign-decision"; params: ApproveDecisionParams; prfOutputB64u: string };

export type OffscreenStepUpApproverRequest = {
  target: typeof OFFSCREEN_TARGET;
  type: typeof OFFSCREEN_STEP_UP_APPROVER;
} & StepUpApproverOp;

export type OffscreenStepUpApproverResponse =
  | { ok: true; result: Record<string, unknown> }
  | { ok: false; error: string; code?: string };
/** background → offscreen: resolve + verify a DID (used by the consent
 *  prompt's verification badge). Reply is a [`VerifyRpDidResult`] via
 *  sendResponse. */
export const OFFSCREEN_VERIFY_DID = "offscreen/verify-did" as const;
/** background → offscreen: enumerate the connected VTA's vault entries.
 *  Loads the holder identity in offscreen (has DOM for WebAuthn-PRF unwrap),
 *  authenticates over REST + DIDComm-authcrypt, posts the canonical
 *  vault/list/0.4 envelope. Reply is a `RuntimeVaultListResponse`'s payload
 *  via sendResponse. */
export const OFFSCREEN_VAULT_LIST = "offscreen/vault-list" as const;
export const OFFSCREEN_REQUEST_TASK = "offscreen/request-task" as const;

export interface OffscreenVaultListRequest {
  target: typeof OFFSCREEN_TARGET;
  type: typeof OFFSCREEN_VAULT_LIST;
  vtaDid: string;
  restBaseUrl: string;
  filter?: VaultListFilter;
}

/** background → offscreen: vault/upsert/0.4. Holder X25519 lives in
 *  offscreen, so the authcrypt sealing of the secret happens there. */
export const OFFSCREEN_VAULT_UPSERT = "offscreen/vault-upsert" as const;

export interface OffscreenVaultUpsertRequest {
  target: typeof OFFSCREEN_TARGET;
  type: typeof OFFSCREEN_VAULT_UPSERT;
  vtaDid: string;
  restBaseUrl: string;
  /** Same shape as RuntimeVaultUpsertRequest minus the `type` tag. */
  body: Omit<RuntimeVaultUpsertRequest, "type">;
}

/** background → offscreen: vault/delete/0.1. */
export const OFFSCREEN_VAULT_DELETE = "offscreen/vault-delete" as const;

export interface OffscreenVaultDeleteRequest {
  target: typeof OFFSCREEN_TARGET;
  type: typeof OFFSCREEN_VAULT_DELETE;
  vtaDid: string;
  restBaseUrl: string;
  body: Omit<RuntimeVaultDeleteRequest, "type">;
}

/** background → offscreen: vault/release/0.1. Offscreen unpacks the
 *  authcrypt JWE the VTA returns (the holder's private X25519 is the
 *  only key that can). */
export const OFFSCREEN_VAULT_RELEASE = "offscreen/vault-release" as const;

export interface OffscreenVaultReleaseRequest {
  target: typeof OFFSCREEN_TARGET;
  type: typeof OFFSCREEN_VAULT_RELEASE;
  vtaDid: string;
  restBaseUrl: string;
  body: Omit<RuntimeVaultReleaseRequest, "type">;
}

/** background → offscreen: vault/proxy-login/0.1. Same shape as
 *  vault/release — offscreen owns the holder's private X25519 so the
 *  authcrypt unpack happens there; the cleartext SessionBlob flows
 *  back over the bridge in the response. */
export const OFFSCREEN_VAULT_PROXY_LOGIN = "offscreen/vault-proxy-login" as const;

export interface OffscreenVaultProxyLoginRequest {
  target: typeof OFFSCREEN_TARGET;
  type: typeof OFFSCREEN_VAULT_PROXY_LOGIN;
  vtaDid: string;
  restBaseUrl: string;
  body: Omit<RuntimeVaultProxyLoginRequest, "type">;
}

export interface OffscreenSignTrustTaskRequest {
  target: typeof OFFSCREEN_TARGET;
  type: typeof OFFSCREEN_SIGN_TRUST_TASK;
  /** Which VTA's holder identity to sign with — multi-VTA: every VTA
   *  has its own holder DID; the RP-driven `window.vtaWallet.
   *  signTrustTask` doesn't know about this, so background fills it
   *  in from the active connection before forwarding. */
  vtaDid: string;
  /** REST base URL of the active VTA — needed when `params.asDid` is
   *  set so the offscreen can issue `vault/sign-trust-task/0.1` against
   *  the VTA. Optional in shape because the holder-signing path
   *  (when `asDid` is absent) doesn't touch the VTA. */
  restBaseUrl?: string;
  params: SignTrustTaskParams;
}

export interface OffscreenVerifyDidRequest {
  target: typeof OFFSCREEN_TARGET;
  type: typeof OFFSCREEN_VERIFY_DID;
  did: string;
  /** The active agent, which resolves a host-named DID over
   *  `vta/dids/resolve` so the browser never contacts its host (SEC-4045).
   *  `null` when there is none; absent leaves the last one known. */
  vta?: DidResolverVta | null;
}

export interface OffscreenSetDidResolverRequest {
  target: typeof OFFSCREEN_TARGET;
  type: typeof OFFSCREEN_SET_DID_RESOLVER;
  /** The active agent, or `null` when there is none. */
  activeVta: DidResolverVta | null;
}

export interface OffscreenStartInboundRequest {
  target: typeof OFFSCREEN_TARGET;
  type: typeof OFFSCREEN_START_INBOUND;
  /** Which VTAs should be listening. The offscreen reconciles, opening one
   *  session per (agent, that agent's own relay) — the relay comes from the
   *  per-agent inbox map in settings, which the offscreen reads directly, not
   *  from this message. Closes sessions for VTAs no longer present (operator
   *  forgot them). Empty list closes all inbound listeners — used on
   *  fresh-wipe / no-VTA state. */
  vtaDids: string[];
  /** The active agent — the one DID resolution goes through
   *  (`vta/dids/resolve`, SEC-4045). `null` when there is none. */
  activeVta?: DidResolverVta | null;
}

export interface OffscreenGetStatusRequest {
  target: typeof OFFSCREEN_TARGET;
  type: typeof OFFSCREEN_GET_STATUS;
}

export interface OffscreenTransportHealthRequest {
  target: typeof OFFSCREEN_TARGET;
  type: typeof OFFSCREEN_TRANSPORT_HEALTH;
}

export interface OffscreenRunDiagnosticsRequest {
  target: typeof OFFSCREEN_TARGET;
  type: typeof OFFSCREEN_RUN_DIAGNOSTICS;
  vtaDid: string;
}

export interface OffscreenOnboardPrepareRequest {
  target: typeof OFFSCREEN_TARGET;
  type: typeof OFFSCREEN_ONBOARD_PREPARE;
  vtaDid: string;
  /** Mirrors `RuntimeOnboardPrepareRequest.adminScope`. */
  adminScope: AdminScope;
  /** Mirrors `RuntimeOnboardPrepareRequest.context`. */
  context?: string;
  /** Mirrors `RuntimeOnboardPrepareRequest.personaHolder`. */
  personaHolder?: boolean;
}

export interface OffscreenOnboardConnectRequest {
  target: typeof OFFSCREEN_TARGET;
  type: typeof OFFSCREEN_ONBOARD_CONNECT;
  /** Mirrors `RuntimeOnboardConnectRequest.context` — required. */
  context: string;
  /** Mirrors `RuntimeOnboardConnectRequest.createIfMissing`. */
  createIfMissing?: boolean;
  /** Mirrors `RuntimeOnboardConnectRequest.adminScope`. */
  adminScope: AdminScope;
  /** Mirrors `RuntimeOnboardConnectRequest.mediatorDid` — the operator's
   *  answer when the VTA published no mediator of its own. */
  mediatorDid?: string;
}

/** background → offscreen: list the contexts the **pending onboarding's
 *  ephemeral** can see at the agent.
 *
 *  Distinct from `OFFSCREEN_LIST_CONTEXTS`, and the difference is which
 *  identity asks. That one speaks as the wallet's holder, which does not exist
 *  yet during onboarding. This one speaks as the operator-granted ephemeral,
 *  so it can only run between `prepare` and `connect` — which is exactly the
 *  window where the operator has to choose a home context and has nothing to
 *  choose from.
 *
 *  `vta/contexts/list` filters by what the caller may reach, so an
 *  unrestricted grant sees every context and a scoped one sees its own. The
 *  wallet does not filter again; the agent's answer *is* the list of places
 *  this grant could put the wallet. */
export const OFFSCREEN_ONBOARD_CONTEXTS = "offscreen/onboard-contexts" as const;

export interface OffscreenOnboardContextsRequest {
  target: typeof OFFSCREEN_TARGET;
  type: typeof OFFSCREEN_ONBOARD_CONTEXTS;
}

/** background → offscreen: run a DIDComm login. Reply is a
 *  [`RuntimeLoginResponse`] via `sendResponse`. */
export interface OffscreenDidcommLoginRequest {
  /** The vault entry whose persona signs the auth documents, when this origin
   *  has one bound. Absent means the wallet's own identity. Resolved in the
   *  background — see `OffscreenRestLoginRequest.entryId`. */
  entryId?: string;
  /** REST base for the VTA session the persona's signatures go through.
   *  Unused for a holder login. */
  restBaseUrl?: string;
  target: typeof OFFSCREEN_TARGET;
  type: typeof OFFSCREEN_DIDCOMM_LOGIN;
  /** Which VTA's holder identity to authenticate as. Multi-VTA: the
   *  RP-page-facing `window.vtaWallet.loginDidcomm` doesn't know about
   *  the wallet's onboarded VTAs, so background fills this from the
   *  active connection before forwarding. */
  vtaDid: string;
  params: DidcommLoginParams;
}

/** background → offscreen: run the page's `login()`, `auth/challenge/0.1` then
 *  `auth/authenticate/0.3`, over the RP's HTTPS Trust Task binding
 *  (`{baseUrl}/trust-tasks`). The signing must happen here in offscreen,
 *  because that is where the unwrapped holder secret lives (the PRF AES cache
 *  is module-scoped). Background has no access to the cache, so signing from
 *  there hung on encrypted wallets. */
export const OFFSCREEN_REST_LOGIN = "offscreen/rest-login" as const;

export interface OffscreenRestLoginRequest {
  target: typeof OFFSCREEN_TARGET;
  type: typeof OFFSCREEN_REST_LOGIN;
  /** Which VTA's holder identity to sign as. Multi-VTA: background
   *  fills this from the active connection before forwarding. */
  vtaDid: string;
  params: LoginParams;
  /** The vault entry whose persona signs in, when this origin has one bound.
   *  Absent means the wallet's own holder identity — either because the
   *  operator chose it for this site or because there is no attested origin to
   *  bind a persona to. Resolved in the background, where the vault and the
   *  operator's recorded choice live; the offscreen only turns it into the
   *  matching document signer. */
  entryId?: string;
  /** REST base for the VTA session the persona's signatures go through.
   *  Unused for a holder login, which contacts only the RP. */
  restBaseUrl?: string;
}

/** background → offscreen: obtain the fresh approval a `release: stepUp`
 *  disclosure needs.
 *
 *  **In the offscreen, not the background, and the reason is structural.**
 *  Verifying the agent's approve-request resolves a DID, and DID resolution
 *  cannot be statically bundled into an MV3 service worker — a dynamic
 *  `import()` in `background.js` is the one thing CI asserts is absent, because
 *  a service worker cannot load one. So the verify and the signing both happen
 *  here and the background contributes the only thing it uniquely can: a
 *  window for the human. Exactly the shape `OFFSCREEN_APPROVE_SESSION_STEP_UP` already has.
 *
 *  Reply is an [`OffscreenDisclosureStepUpResponse`]. */
export const OFFSCREEN_DISCLOSURE_STEP_UP = "pnm/offscreen-disclosure-step-up" as const;

export interface OffscreenDisclosureStepUpRequest {
  target: typeof OFFSCREEN_TARGET;
  type: typeof OFFSCREEN_DISCLOSURE_STEP_UP;
  /** The agent that refused, and the transport to answer it on. */
  vtaDid: string;
  restBaseUrl?: string;
  /** The requesting page's origin — display only, for the prompt. */
  origin: string;
  /** The refusal, verbatim. Its `approveRequest` is UNVERIFIED here; nothing
   *  in it may be shown until `verifyDisclosureStepUp` has passed. */
  refusal: {
    previewId: string;
    previewRetained: boolean;
    unverifiedApproveRequest: Record<string, unknown>;
    /** The refusal's `details.expects`, unverified; absent when it had none. */
    expects?: unknown;
  };
}

export type OffscreenDisclosureStepUpResponse =
  | { ok: true }
  | { ok: false; error: string };

/** offscreen → background: raise the DISCLOSURE step-up prompt for a VERIFIED
 *  approve-request. Everything here came out of the signature.
 *
 *  Deliberately its own message rather than reusing [`RUNTIME_STEP_UP_CONSENT`]:
 *  that one is answered through `gatedConsent`, which returns true outright for
 *  an origin the holder ticked "remember this site" for. Right for a login
 *  step-up; wrong for this one, where the whole requirement is that the holder
 *  decides *each time*. An origin-level grant answering for them would turn
 *  "each time" into "once per site". */
export const RUNTIME_DISCLOSURE_STEP_UP_CONSENT = "vta-wallet/disclosure-step-up-consent" as const;

export interface RuntimeDisclosureStepUpConsentRequest {
  type: typeof RUNTIME_DISCLOSURE_STEP_UP_CONSENT;
  origin: string;
  /** The agent that asked — the proven signer of the approve-request. */
  agentDid: string;
  /** From the verified context. Who would receive the claims. */
  verifierDid?: string;
  /** From the verified context. What would leave. */
  claimTypes: string[];
  /** From the verified context. The verifier's stated reason, if any. */
  purpose?: string;
}

export interface RuntimeDisclosureStepUpConsentResponse {
  approved: boolean;
}

/** background → offscreen: approve a session step-up. Reply is a
 *  [`RuntimeApproveSessionStepUpResponse`] via `sendResponse`. Mid-flow the
 *  offscreen calls back with a [`RuntimeStepUpConsentRequest`] once the
 *  approve-request has verified — the background raises the consent prompt
 *  then, not before. */
export interface OffscreenApproveSessionStepUpRequest {
  target: typeof OFFSCREEN_TARGET;
  type: typeof OFFSCREEN_APPROVE_SESSION_STEP_UP;
  /** The active connection's VTA — whose holder signs. Set by the background,
   *  never by the page. */
  vtaDid: string;
  params: ApproveSessionStepUpParams;
  /** The RP page's origin — threaded through so the mid-flow consent prompt
   *  can show it (and honour per-origin trust). Display only, never auth. */
  origin: string;
  /** The RP DID `origin` is pinned to by an approved sign-in, as the
   *  background read it when it checked `params.rpDid` against the pin. Set
   *  by the background, never by the page; the offscreen counts it as an
   *  enrolled executor for this step-up (`rpStepUpExecutorDids`). */
  signedInRpDid?: string;
  /** The vault entry (persona) this origin signs in as, when it has one —
   *  decided by the background exactly as sign-in decides it, never named by
   *  the page. The approve-response is then signed as that persona, through
   *  the VTA, because that persona is the session's subject. Absent: the
   *  wallet's own key signs, as it signed the login. */
  entryId?: string;
  /** The active connection's REST base URL, for the persona's VTA signing. */
  restBaseUrl?: string;
}

/** offscreen → background: raise the step-up consent prompt for a VERIFIED
 *  approve-request. Every member below is post-verification: `rpDid` has been
 *  checked equal to the document's proven issuer, and `reason` comes from
 *  inside the signature — never from the unsigned start-response copy. */
export interface RuntimeStepUpConsentRequest {
  type: typeof RUNTIME_STEP_UP_CONSENT;
  /** The RP page's origin, echoed from the [`OffscreenApproveSessionStepUpRequest`]. */
  origin: string;
  /** The RP DID (== the approve-request's proven issuer), re-checked against
   *  the origin's pin before the prompt is raised. */
  rpDid: string;
  /** The holder DID that will sign the approve-response. */
  holderDid: string;
  /** The RP's reason from inside the verified document. Absent when the
   *  signed payload carried none — the prompt then shows its plain
   *  origin/rpDid text. */
  reason?: string;
}

export interface RuntimeStepUpConsentResponse {
  approved: boolean;
}


/** What a page may propose. Two members, and no more: the RP proposes; it never
 *  authorizes, and it never supplies anything that carries authority. */
export interface RequestTaskParams {
  /** Type URI of the task. */
  type: string;
  /** Proposed payload. The VTA validates it against the task's closed schema. */
  payload: Record<string, unknown>;
}

/** Whatever the VTA replied — including a rejection.
 *
 *  A `requireConsent` reject is not an error: it carries the VTA-signed consent
 *  requests an approver must see, and the digest the page must display for the
 *  cross-device match. Surfacing it as a thrown error would discard the informed-
 *  consent flow at the last hop, so it is returned as a result. */
export type RequestTaskResult = Record<string, unknown>;

/**
 * A refusal, with the machine-readable half kept.
 *
 * Every handler on this bridge used to collapse a rejection to
 * `e instanceof Error ? e.message : String(e)`, and the console's
 * `interpretOutcome` then re-wrapped that string in a fresh `Error`. By the
 * time a pane saw the failure, the agent's stable code and its structured
 * context were gone and only prose remained — so a pane wanting to *act* on a
 * particular refusal had one option left, matching on the message text, which
 * is exactly what R3.7 forbids. The concrete case that forced this: the holder
 * deleting a profile that personas are still bound to is refused with an
 * extended code and a `details.personaDids` naming them, and the console could
 * render neither the reason nor the list.
 *
 * **The human string stays REQUIRED.** Most failures have no code worth
 * switching on — a dead connection, a transport timeout — and a pane must
 * always have something to show. `code` and `details` are what a pane branches
 * on *when they are there*; `error` is what it renders regardless.
 *
 * **`details` is plain JSON, and that is not a style note.**
 * `chrome.runtime.sendMessage` serializes, so an `Error` instance (or anything
 * else with behaviour) arrives as `{}` — a details object that looks present
 * and says nothing. `relayFailure` in `relay-failure.ts` is the one place that
 * builds this, and it round-trips the value through JSON so the shape a pane
 * receives is the shape the sender saw.
 *
 * **Console relay only.** {@link RuntimeRequestTaskResponse} — the page-facing
 * one — deliberately does not use this: `requestTask` hands a page whatever the
 * VTA said, and the agent's internal reason for refusing is not a site's to
 * read. `handleRequestTask` narrows back to prose on the way out.
 */
export interface RelayTaskFailure {
  ok: false;
  /** Human-readable prose. Always present; it is what a pane renders when it
   *  has nothing better. */
  error: string;
  /**
   * The stable machine-readable code, when the failure carried one.
   *
   * Two namespaces arrive here, and both are stable enough to match on with
   * `===`. A Trust-Task refusal carries the code the *agent* emitted, verbatim
   * off the `trust-task-error` document — a SPEC §8.3 standard code
   * (`permissionDenied`, `taskFailed`) or a §8.5 extended one
   * (`persona/profile/delete:profileInUse`). Anything else carries the client's
   * own `VtaErrorCode`, which is `e.`-prefixed (`e.client.timeout`) and so
   * cannot be confused with an agent's.
   *
   * The agent's code is preferred over the `VtaErrorCode` the client coerced it
   * to, because that coercion is lossy by design: `coerceTrustTaskCode` buckets
   * every extended code it does not recognise into `e.p.msg.bad_request`, and
   * its own doc comment says a caller that needs the actual meaning must read
   * the raw code. This is that caller.
   */
  code?: string;
  /**
   * The task-specific structured context the agent sent with its refusal —
   * `TrustTaskErrorPayload.details`, e.g. `{ personaDids: [...] }`.
   *
   * Absent rather than `{}` when there was none: an empty object reads as
   * "there is context and it is empty", which sends a pane looking for a
   * member that was never sent.
   */
  details?: unknown;
}

export interface RuntimeRequestTaskRequest {
  type: typeof RUNTIME_REQUEST_TASK;
  params: RequestTaskParams;
  origin: string;
}

/** What a *page* is told. Prose on failure, and deliberately nothing more —
 *  see {@link RelayTaskFailure} for why the console's shape stops here. */
export type RuntimeRequestTaskResponse =
  | { ok: true; result: RequestTaskResult }
  | { ok: false; error: string };

export interface OffscreenRequestTaskRequest {
  target: typeof OFFSCREEN_TARGET;
  type: typeof OFFSCREEN_REQUEST_TASK;
  vtaDid: string;
  restBaseUrl: string;
  /**
   * The origin the browser attributed to the proposing page, when there is one.
   *
   * **Absent for the management console, deliberately.** `requestTask` stamps
   * this into `payload.ext["openvtc.origin"]` so the origin a human approves is
   * bound to the payload that executes — which is essential when a *page*
   * proposed the task and meaningless when the operator is driving their own
   * console. `requestTask`'s own contract says a caller with no attested origin
   * should omit it rather than invent one, and inventing one here was not free:
   * it put an `ext` member on every payload, and an agent whose struct has
   * drifted from its schema rejects the whole request as malformed.
   *
   * The page path is unaffected — `background.ts` still refuses a page-facing
   * message that carries no browser-attested origin, which is where that
   * requirement is enforced.
   */
  origin?: string;
  params: RequestTaskParams;
}

/**
 * What the offscreen document answers, for both callers of this one message.
 *
 * The offscreen half serves the page relay and the console relay alike — that
 * reuse is the point of `OFFSCREEN_REQUEST_TASK` — so it answers with the
 * richer shape and the *background* decides who is entitled to see it. The
 * console path passes it through; `handleRequestTask` narrows it to prose
 * before it reaches a page. Answering the page with the whole thing would widen
 * the page-facing surface by accident, which is the sort of change nothing
 * fails on.
 */
export type OffscreenRequestTaskResponse =
  | { ok: true; result: RequestTaskResult }
  | RelayTaskFailure;

/** manager console → background: run one administration task at the agent.
 *
 *  **Deliberately NOT in {@link PAGE_FACING_RUNTIME_TYPES}, and deliberately
 *  absent from `content.ts`'s dispatch table.** Granting authority at an agent,
 *  revoking it and destroying contexts is operator surface; a web page has no
 *  business proposing any of it, and the relay it *is* allowed to use
 *  ({@link RUNTIME_REQUEST_TASK}) prompts a human for every single call.
 *
 *  `sender.id === chrome.runtime.id` does not separate the two — a content
 *  script passes it. The discriminator is `sender.url`, which the browser sets
 *  and a page cannot influence: an extension page's is under
 *  `chrome.runtime.getURL("")`, a content script's is the page it was injected
 *  into. `background.ts` gates on exactly that.
 *
 *  Carries `params` and nothing else. The console composes a typed envelope
 *  with the `@openvtc/pnm-core/admin` helpers, but only its `type` and
 *  `payload` cross this boundary — the device mints `id`, `issuedAt`, `issuer`
 *  and `recipient` inside its own trust boundary and the channel signs the
 *  result, exactly as it does for a page-proposed task. See
 *  `core/src/vta/request-task.ts` for why that division is not negotiable. */
export const RUNTIME_MANAGER_TASK = "vta-wallet/manager-task" as const;

export interface RuntimeManagerTaskRequest {
  type: typeof RUNTIME_MANAGER_TASK;
  params: RequestTaskParams;
}

/** What the console is told. A failure keeps its code and details — the console
 *  is the operator's own surface, and a pane that cannot tell one refusal from
 *  another can only print the prose and stop. See {@link RelayTaskFailure}. */
export type RuntimeManagerTaskResponse =
  | { ok: true; result: RequestTaskResult }
  | RelayTaskFailure;

// ── Mediator Lens ────────────────────────────────────────────────────────────
//
// The console's view of a **mediator** — the relay carrying an agent's mail —
// rather than of the agent. A mediator serves its own operations surface
// (`messaging/*`: statistics, queues, accounts, a traffic monitor) as Trust
// Tasks addressed to its own DID, and the wallet already holds an authenticated
// session with it for each agent's inbox. These messages run those tasks over
// that session: no new socket, and no key leaves the offscreen document.
//
// Operator surface, like `RUNTIME_MANAGER_TASK`: NOT page-facing, absent from
// `content.ts`, and gated on `sender.url` in the background.

/** manager console → background → offscreen: one Mediator Lens operation. */
export const RUNTIME_MEDIATOR = "vta-wallet/mediator-lens" as const;
export const OFFSCREEN_MEDIATOR = "offscreen/mediator" as const;

/**
 * What the console may ask of a mediator.
 *
 * `mediatorDid` + `vtaDid` name a (relay, agent) pair — the session is
 * authenticated as that agent's holder, and the mediator decides what that
 * holder may see. The offscreen document runs the operation only over a
 * session the wallet already holds for its own traffic; it never opens
 * standing at a mediator the console points it at.
 */
export type MediatorOp =
  /** Run one `messaging/*` task. Same carrier rule as the manager relay: only
   *  `type` and `payload` travel; the device mints and signs the envelope. */
  | { kind: "task"; mediatorDid: string; vtaDid: string; params: RequestTaskParams }
  /** Who the session is (holder DID) and what the mediator is (its release,
   *  read from its public `readyz`). */
  | { kind: "probe"; mediatorDid: string; vtaDid: string }
  /** Where a DID's mail goes: the mediator its `DIDCommMessaging` service names. */
  | { kind: "locate"; did: string }
  /** Every (relay, agent) pair the wallet holds a session for. */
  | { kind: "relays" };

export interface RuntimeMediatorRequest {
  type: typeof RUNTIME_MEDIATOR;
  op: MediatorOp;
}

export interface OffscreenMediatorRequest {
  target: typeof OFFSCREEN_TARGET;
  type: typeof OFFSCREEN_MEDIATOR;
  op: MediatorOp;
}

export interface MediatorProbe {
  mediatorDid: string;
  vtaDid: string;
  /** The DID the session is authenticated as — the mediator account. */
  holderDid: string;
  /** Whether this relay is the agent's inbox (vs. a hop it only sends through). */
  isInbox: boolean;
  /** The mediator's release, when its `readyz` answered with one. */
  version?: string;
  /** Why the version could not be read, when it could not. */
  versionError?: string;
}

export interface MediatorLocation {
  did: string;
  /** Absent when the DID names no mediator — it may not receive DIDComm at all. */
  mediatorDid?: string;
}

export interface KnownRelay {
  mediatorDid: string;
  vtaDid: string;
  isInbox: boolean;
  state: "connecting" | "live" | "closed";
}

export type MediatorOpResult = RequestTaskResult | MediatorProbe | MediatorLocation | KnownRelay[];

export type RuntimeMediatorResponse = { ok: true; result: MediatorOpResult } | RelayTaskFailure;

/**
 * Port name for the live traffic monitor, console → offscreen.
 *
 * A port rather than a message pair because the feed is a stream, and because
 * its lifetime *is* the subscription's: the offscreen document unsubscribes the
 * moment the console tab's port disconnects, so a closed tab never holds one of
 * the mediator's three subscription slots for longer than a lease. The offscreen
 * document gates the connection on `sender.url`, exactly as the background gates
 * `RUNTIME_MEDIATOR`.
 */
export const MEDIATOR_MONITOR_PORT = "vta-wallet/mediator-monitor" as const;

/** console → offscreen, once, as the port's first message. */
export interface MonitorOpen {
  kind: "open";
  mediatorDid: string;
  vtaDid: string;
  /** A `MonitorFilter`. Typed loosely here so this module stays free of the
   *  core import; the offscreen document passes it through to the mediator,
   *  which validates it against the schema and narrows it. */
  filter?: Record<string, unknown>;
}

/** offscreen → console. */
export type MonitorMessage =
  | { kind: "granted"; subscriptionId: string; filter: Record<string, unknown>; expiresAt: string }
  /** One sequenced update: `events`, `gap` or `heartbeat`. */
  | { kind: "update"; update: Record<string, unknown> & { kind: string } }
  | { kind: "ended"; reason: string; code?: string };

/**
 * Every runtime message type a *web page* can originate through the content
 * script — the exact set whose origin must be the browser's, not the message
 * body's (see `attestedOrigin`).
 *
 * This is the source of truth. `background.ts` builds its `PAGE_FACING_TYPES`
 * from this array, so a new page-facing method added here is origin-checked
 * automatically. The failure this prevents is the one that shipped: `requestTask`
 * was added and *not* added to the origin set, so the one method whose origin
 * ends up inside a signed consent digest was reading it from the page.
 *
 * The content script's own dispatch table (`content.ts`) cannot import this — it
 * bundles as a classic script — so it duplicates the method list by hand. Keep
 * the two in step; the `page_facing_types_cover_the_content_dispatch_table`
 * assertion in `background.ts` fails if a type here has no home.
 */
/** content → background: a person's click on a trigger link. Declared here,
 *  above the list it is in; the rest of the sign-in protocol is at the end of
 *  this file. */
export const RUNTIME_TRIGGER_LINK = "vta-wallet/trigger-link" as const;
/** content script → background: the number the portal shows for a request
 *  the person clicked the code of (contract C11). */
export const RUNTIME_TRIGGER_LINK_NUMBER = "vta-wallet/trigger-link-number" as const;

/** The content script asks whether a wallet is connected, to decide whether to
 *  take a trigger-link click (VTI-LNK-056, C2). It used to read
 *  `chrome.storage.local` itself; that area is now closed to content scripts
 *  (`setAccessLevel`), so it asks. The answer stays in the content script and
 *  never reaches the page. */
export const RUNTIME_WALLET_READY = "vta-wallet/wallet-ready" as const;
export interface RuntimeWalletReadyRequest {
  type: typeof RUNTIME_WALLET_READY;
}
export type RuntimeWalletReadyResponse = { ok: true; result: { ready: boolean } };

// ─── Data rooms for a page: `window.vtaWallet.rooms` (P7b) ──────────────────
//
// VTI `docs/05-design-notes/data-rooms-files.md` §8.5. A page never drives a
// `rooms/*` task: `requestTask` and `signTrustTask` still refuse the whole
// family (`page-task-policy.ts`). It calls these methods, whose verbs are fixed,
// whose flows run in the extension, and whose answers are views the wallet
// built — never a task result, a presentation, a signed document or a key.
//
// Every call names `hostDid`, the community whose portal the page claims to be.
// The background refuses unless the page's browser-attested origin is the
// origin of that DID document's `SignInPortal`, and acts only on rooms the
// member shared with that origin (`room-page-policy.ts`).

/** page → background, through the content script: one room operation. */
export const RUNTIME_ROOMS_PAGE = "vta-wallet/rooms-page" as const;

export type RoomsPageOp =
  | { op: "list"; hostDid: string }
  /** `member` is the DID the page says is signed in. A hint only: the wallet
   *  offers just the identities it holds for this community, and uses this to
   *  pre-tick among them, never to add one. */
  | { op: "choose"; hostDid: string; suggest?: string; member?: string }
  | { op: "forget"; hostDid: string; roomId: string }
  | { op: "info"; hostDid: string; roomId: string }
  | { op: "browse"; hostDid: string; roomId: string; prefix?: string; sinceVersion?: number }
  | { op: "read"; hostDid: string; roomId: string; key: string }
  /** The room as a reader shows it: every record listed, read, verified and
   *  put through the reading rules (`assembleRoomRecords`). Never prompts. */
  | { op: "conversation"; hostDid: string; roomId: string }
  /** This community's offers of its rooms to the identities the member uses here. Never prompts. */
  | { op: "offers"; hostDid: string }
  /** Ask to accept one: the member decides in the wallet's own window. `member`
   *  picks among the identities offered the room, never adds one. */
  | { op: "acceptOffer"; hostDid: string; roomId: string; member?: string }
  | {
      op: "putNote";
      hostDid: string;
      roomId: string;
      title: string;
      body?: string;
      description?: string;
      tags?: string[];
    }
  /** A chat message: text and no title (`writeMessageAsMember`). Confirmed like a note.
   *  `replyTo` names the record it answers: written as `inReplyTo` only where the
   *  room's profile lists it, else refused (`recordMembersNotListed`) — never sent
   *  without it. The wallet shows the member what is being answered. */
  | { op: "putMessage"; hostDid: string; roomId: string; body: string; replyTo?: { key: string; version?: number } }
  /** React to a record with `value` (an emoji, at most 64 code points): a record of
   *  kind `reaction` naming it (`writeReactionAsMember`). Confirmed in the wallet;
   *  refused (`recordMembersNotListed`) where the profile lists no `kind` and `inReplyTo`. */
  | { op: "react"; hostDid: string; roomId: string; key: string; version?: number; value: string }
  /** Withdraw the member's own reaction `value` on a record (`withdrawReactionAsMember`).
   *  Confirmed in the wallet. Answers `{ withdrawn: 0 }` when they have none there. */
  | { op: "unreact"; hostDid: string; roomId: string; key: string; value: string };

export interface RuntimeRoomsPageRequest {
  type: typeof RUNTIME_ROOMS_PAGE;
  /** Overwritten by the background with the browser-attested origin. */
  origin: string;
  params: RoomsPageOp;
}

export type RuntimeRoomsPageResponse = { ok: true; result: unknown } | PageFailure;

/** A room the member shared with this page's origin. */
export interface PageRoomView {
  roomId: string;
  /** The member (persona DID) the wallet acts as in this room for this page. */
  member: string;
  /** The epoch the member's VTA is at, and the earliest it can read. */
  epoch?: number;
  earliestReadableEpoch?: number;
  /** False when the VTA no longer holds keys for it (removed, or not yet welcomed).
   *  True for an open room the member is in, which has no keys to hold: it is
   *  read with the offer's credentials, and has no `epoch`. */
  held: boolean;
  sharedAt: string;
  expiresAt: string;
  /**
   * The room's name: its own profile's name where it has one
   * (`rooms/keys/profile/read`), else — for a room this community owns — the
   * label its administrators gave it, as the community's record of the member's
   * rooms carries it (`vtc/rooms/memberships/list`). Absent whenever the wallet has
   * learned neither — the page then shows the room's DID. Plain text.
   */
  label?: string;
  /** The room's tier, as the same offer carried it. */
  visibility?: string;
  /**
   * The room's own state in its owner's lifecycle, as the community's record
   * carries it (`vtc/rooms/memberships/list/0.2`): archived (`roomAccess`
   * `readOnly` or `noAccess`), scheduled for removal (`purgeAt`), removed.
   * Absent for an active room the record does not mark, and for a room the
   * community does not own. Spelled as the community's member portal reads it.
   */
  roomState?: "active" | "archived" | "removalScheduled" | "purging" | "removed";
  roomAccess?: "readOnly" | "noAccess";
  purgeAt?: string;
  /**
   * Where `label` came from: `profile` — the room's own profile, sealed inside
   * it and read by the member's VTA (`rooms/keys/profile/read`), which wins —
   * or `community`, the label of the community's offer.
   */
  labelSource?: "profile" | "community";
  /** What the room says it is for, from its profile. Plain text, never markup. */
  description?: string;
  /** The profile predates the room's latest epoch advance and was not written again since. */
  profileStale?: boolean;
  /** Somebody without the standing to name the room wrote a newer profile; it was ignored. */
  renameRefused?: boolean;
}

/** What the wallet keeps of one room's profile for a view — text only, already inert. */
export interface RoomProfileSummary {
  status: "found" | "absent" | "cleared";
  name?: string;
  description?: string;
  emoji?: string;
  stale: boolean;
  renameRefused: boolean;
}

/** `rooms.info`: the room as its host reports it to the member. */
export interface PageRoomInfoView {
  roomId: string;
  visibility: string;
  epoch: number;
  /** The member the wallet acts as in this room. */
  member: string;
  limits: unknown;
  usage: unknown;
}

/** One row of `rooms.browse`: metadata, never a body. */
export interface PageRecordSummary {
  key: string;
  version: number;
  updatedAt: string;
  status?: string;
  epoch?: number;
  author?: string;
  /** `open` rooms only: on a sealed room the title is inside the body. */
  title?: string;
  description?: string;
  /** When the host stored the record's first version: what messages without `writtenAt` are ordered by. */
  createdAt?: string;
  /** The author of the record's first version, as the host recorded it (`open` and `attributed`). */
  createdBy?: string;
  /** `open` rooms only: on a sealed room the kind is inside the body. */
  kind?: string;
}

export interface PageListingView {
  records: PageRecordSummary[];
  complete: boolean;
  /** The member's VTA's account of what it checked. A verdict, never a failure. */
  verification: unknown;
}

/** `rooms.read`: one record, verified before any of it is shown. */
export interface PageRecordView {
  key: string;
  version: number;
  status: string;
  updatedAt: string;
  author?: string;
  title?: string;
  description?: string;
  /** Markdown, untrusted text from another member: render it inert. */
  body?: string;
  tags?: string[];
  file?: { name: string; mediaType?: string; size: number };
  /**
   * `note`, `message`, `reaction`, or a kind to show as a note; absent means a
   * note (trust-tasks-tf #1027). A message's and a reaction's `body` is plain
   * text, never markup, and a page opens no link in it unless the member asks
   * and confirms.
   */
  kind?: string;
  /** The record this one answers, or a reaction responds to. Resolved only against records the page already holds. */
  inReplyTo?: { key: string; version?: number };
  /** When the author says they wrote it — their claim, judged against `createdAt` (more than 24 hours before it: backdated). */
  writtenAt?: string;
  /** Present when this version is an edit: the author's claim of when. */
  editedAt?: string;
  createdAt?: string;
  createdBy?: string;
  /** Past its `validUntil`: nothing of the record is in the view. Shown only on an explicit request, marked expired. */
  expired?: true;
  validUntil?: string;
  /**
   * Its author cannot be verified — their DID no longer resolves, or the proof
   * fails against their current DID document where the one at the time it was
   * stored could not be had. Nothing of the record is in the view.
   */
  authorUnverified?: true;
  /** False on an `open` room, where the host stores and can alter cleartext. */
  sealed: boolean;
  verification: unknown;
}

/**
 * One record of `rooms.conversation`, as the reading rules show it
 * (`RoomRecordView`, `@openvtc/pnm-core/rooms`). Only a `note` and a `message`
 * carry content; every other `shown` carries none of the record. Every text
 * member is another member's words: plain text on a message, markdown rendered
 * inert on a note, and never a link the page follows unasked.
 */
export interface PageConversationRecord {
  key: string;
  version: number;
  status?: string;
  shown: "note" | "message" | "withdrawn" | "retracted" | "placeholder" | "refused" | "unreadable";
  /** The verified signer (sealed), or the host's record of the writer (`open`). */
  author?: string;
  title?: string;
  description?: string;
  body?: string;
  tags?: string[];
  /** The record carries a file: what the page shows of it. Fetched with `getFile`. */
  file?: { name: string; mediaType?: string; size: number };
  /** When it was written, as far as the reading rules let it be said: `at` the
   *  author's claim where plausible; `implausible` with no time; `arrivedLate`
   *  when the claim is more than 24 hours before the room received it. */
  written: { at?: string; implausible?: true; arrivedLate?: { claimed: string; received: string } };
  /** The instant it is ordered by (ISO), and which one that is. */
  orderAt: string;
  orderedBy: "writtenAt" | "createdAt" | "updatedAt" | "readAt";
  /** This version is an edit; `at` absent when the claim is implausible. */
  edited?: { at?: string };
  /** The record this one answers; `available: false` when it cannot be shown. */
  replyTo?: { key: string; version?: number; available: boolean; changed?: "edited" };
  /** Reactions to it, each value counted once per author. */
  reactions: { value: string; count: number; authors: string[] }[];
  /** A version by someone other than the record's earlier author: never shown as theirs. */
  rewrite?: { by: string; original: string };
  /** Why it is refused, unreadable or a placeholder. */
  reason?: string;
}

/** `rooms.conversation`: the room's records, oldest first, and its members' own names. */
export interface PageConversationView {
  records: PageConversationRecord[];
  /** Each author's name in this room, by DID, as they gave it themselves (`memberProfile`). Their claim, not a verified name. */
  names: Record<string, string>;
  /** False when the listing stopped at a page bound: older records are missing. */
  complete: boolean;
  /** The member's VTA's account of the listing. A verdict, never a failure. */
  verification: unknown;
}

/** page ⇄ background: one file transfer, over a port the content script opens. */
export const ROOM_FILES_PAGE_PORT = "vta-wallet/room-files-page" as const;

/**
 * page ⇄ background: one room's change signal, over a port the content script
 * opens (`rooms.watch`). The background checks the port's browser-attested
 * origin and the member's share, arms a watch on the room through the member's
 * VTA (`rooms/keys/watch/0.1`), and relays the room's `rooms/keys/changed`
 * signal — content-free: that the room moved, and to which version — until the
 * port closes, when the watch is cancelled.
 */
export const ROOM_WATCH_PAGE_PORT = "vta-wallet/room-watch-page" as const;

/** page → background. `watch` first, once; then `read` after each read of the room, and `ping` to keep the port. */
export type RoomWatchPageMessage =
  | { kind: "watch"; hostDid: string; roomId: string; sinceVersion?: number }
  /** The page read the room to `version`: a watch that fired or lapsed is armed again from there. */
  | { kind: "read"; version?: number }
  | { kind: "ping" };

/** Where a page's watch stands (`RoomWatchState`, by name only). */
export type PageRoomWatchState = "arming" | "armed" | "fired" | "refused" | "unavailable" | "lapsed";

/** background → page. */
export type RoomWatchPageEvent =
  | { kind: "state"; state: PageRoomWatchState }
  /** The room moved past what the page read: read it again, then say `read`. Nothing of what changed. */
  | { kind: "changed"; latestVersion: number }
  | { kind: "failed"; error: string; code: PageErrorCode };

/** page → background, once, as the port's first message. */
export type RoomFilesPageOpen =
  | { kind: "get"; hostDid: string; roomId: string; key: string }
  | {
      kind: "put";
      hostDid: string;
      roomId: string;
      name: string;
      mediaType?: string;
      size: number;
      title?: string;
      description?: string;
      tags?: string[];
    };

/** page → background, after `ready` on a put: the file, in order, then `end`. */
export type RoomFilesPageUpload = { kind: "data"; data: string /* base64url */ } | { kind: "end" };

/** background → page. A download's bytes come only after the whole file verified. */
export type RoomFilesPageMessage =
  | { kind: "progress"; stage: string; done?: number; total?: number }
  /** The member confirmed the upload: send the bytes. */
  | { kind: "ready" }
  | { kind: "put"; key: string; version: number; size: number }
  | {
      kind: "got";
      file: { name: string; mediaType?: string; size: number };
      author: string;
      /** Whether `author` signed the record. An open room's record is not signed: there the
       *  author and the digest the file matched are the host's word. */
      signed: boolean;
      version: number;
      title?: string;
      description?: string;
      tags?: string[];
    }
  | { kind: "data"; data: string /* base64url */ }
  | { kind: "done" }
  | { kind: "failed"; error: string; code: PageErrorCode };

// ─── A member's directory card for a page: `window.vtaWallet.directory` ──────
//
// `vtc/directory/card/publish/0.1`. A page never drives a `vtc/directory/*`
// task or `keys/sign-document` (`page-task-policy.ts` refuses both): it asks to
// publish the member's card, and the wallet does the rest — reads the card as
// the member, shows the person every value and that anyone can read it, has the
// agent sign it as the member's DID, and sends it — or does nothing.
//
// The call names `hostDid`, the community whose portal the page claims to be.
// The background refuses unless the page's browser-attested origin is the
// origin of that DID document's `SignInPortal` (`directory-page.ts`).

/** page → background, through the content script: one directory operation. */
export const RUNTIME_DIRECTORY_PAGE = "vta-wallet/directory-page" as const;

/** `member` is the DID the page says is signed in: a hint that picks among the
 *  identities the wallet holds for this community, never adds one.
 *
 *  `marks`, `mark`, `putList` and `deleteList` reach the member's own marks on
 *  other members — stars, petnames, lists (`persona/contact/{put,list}/1.1`) — kept in
 *  the member's own agent, never at the community. The page is the community's
 *  code, so the wallet asks the person once, per community, before it hands it
 *  any (`directory-page.ts`). */
export type DirectoryPageOp =
  | { op: "publishCard"; hostDid: string; member?: string }
  | { op: "marks"; hostDid: string; member?: string }
  | {
      op: "mark";
      hostDid: string;
      member?: string;
      entryId: string;
      starred?: boolean;
      petname?: string;
      removePetname?: true;
      /** Replaces the set; empty takes the entry off every list. */
      lists?: string[];
    }
  | { op: "putList"; hostDid: string; member?: string; listId?: string; name?: string; colour?: string }
  | { op: "deleteList"; hostDid: string; member?: string; listId: string }
  /** Fill `credential`-sourced fields from a credential the member's agent
   *  holds (`vtc/directory/card/present/0.1`): the wallet finds the
   *  credentials the fields accept, the person picks one and sees every claim
   *  it discloses, and the agent presents it. */
  | { op: "presentCredential"; hostDid: string; member?: string; fields: string[] };

/** The member's marks on one directory entry. */
export interface PageEntryMark {
  starred: boolean;
  petname?: string;
  lists?: string[];
}

/** One of the member's lists. */
export interface PageMarkList {
  listId: string;
  name: string;
  colour?: string;
  order: number;
  contactCount: number;
}

/** The member's marks for one community's directory, by entry. */
export interface PageMarksView {
  entries: Record<string, PageEntryMark>;
  lists: PageMarkList[];
}

export interface RuntimeDirectoryPageRequest {
  type: typeof RUNTIME_DIRECTORY_PAGE;
  /** Overwritten by the background with the browser-attested origin. */
  origin: string;
  params: DirectoryPageOp;
}

/** Where the member's card stands once the wallet published it. */
export interface PagePublishedCardView {
  state: "published" | "awaitingSignature";
  cardDigest?: string;
  publishedAt?: string;
}

/** One value a presentation put on the member's card. */
export interface PageVerifiedValue {
  value: unknown;
  /** The credential's issuer: the value's badge. */
  issuer: string;
  credentialType: string;
  verifiedAt: string;
  /** When the community withdraws it: the credential's expiry. */
  validUntil?: string;
}

/** The verified values now on the member's card, by field. */
export interface PageVerifiedFieldsView {
  verified: Record<string, PageVerifiedValue>;
  revision: number;
}

export type RuntimeDirectoryPageResponse =
  | {
      ok: true;
      result:
        | PagePublishedCardView
        | PageMarksView
        | PageEntryMark
        | PageMarkList
        | { deleted: boolean }
        | PageVerifiedFieldsView;
    }
  | PageFailure;

// ─── The member's held notifications for a page: `window.vtaWallet.notifications`
//
// The community's portal shows a member the notifications their agent holds of
// the events programme's kinds (`event`, `bookingHost`, `schedulingPoll`,
// `eventFeedback`, `eventSpeaker`; VTI-NTF-064 – 077) — only those this
// community holds the thing of and addressed to the identity the member signs
// in with there, and only the reference: identifier, the task that opens it,
// audience, period, status (VTI-NTF-003). An invitation only the member's own
// key may answer — hosting a team booking page, speaking at an event — is
// answered by `answer`: the wallet asks the person in its own window, then
// signs as the member and sends it (`notifications-page.ts`).

/** page → background, through the content script: one notifications operation. */
export const RUNTIME_NOTIFICATIONS_PAGE = "vta-wallet/notifications-page" as const;

/** `member` is the DID the page says is signed in: a hint that picks among the
 *  identities the wallet holds for this community, never adds one. */
export type NotificationsPageOp =
  | { op: "list"; hostDid: string; member?: string; kinds?: string[] }
  | { op: "answer"; hostDid: string; member?: string; recordId: string; accept: boolean };

/** One held notification, as a portal is shown it. */
export interface PageHeldNotification {
  /** The agent's record of it: what `answer` names. */
  recordId: string;
  kind: string;
  /** The thing's identifier at the community. */
  subjectId: string;
  /** The Trust Task the notification says opens it. */
  openWith: string;
  audience: string;
  status: "available" | "withdrawn";
  validFrom?: string;
  validUntil?: string;
  receivedAt: string;
  dismissed: boolean;
  /** Whether `answer` accepts this one: a standing `bookingHost` or `eventSpeaker`. */
  answerable: boolean;
}

export interface PageNotificationsView {
  notifications: PageHeldNotification[];
}

/** What `answer` did. Only the outcome; the community's reply stays with the wallet. */
export interface PageInvitationAnswerView {
  kind: "bookingHost" | "eventSpeaker";
  subjectId: string;
  answer: "accepted" | "declined";
}

export interface RuntimeNotificationsPageRequest {
  type: typeof RUNTIME_NOTIFICATIONS_PAGE;
  /** Overwritten by the background with the browser-attested origin. */
  origin: string;
  params: NotificationsPageOp;
}

export type RuntimeNotificationsPageResponse =
  | { ok: true; result: PageNotificationsView | PageInvitationAnswerView }
  | PageFailure;

/** background → offscreen: the work behind a page's notifications call, after
 *  the background checked the page is the community's portal. */
export const OFFSCREEN_NOTIFICATIONS_PAGE = "offscreen/notifications-page" as const;

export type OffscreenNotificationsPageOp =
  /** The community's portal origin and Trust-Task endpoint, from its verified DID document. */
  | { op: "portal"; hostDid: string }
  /** The identities the member signs in with at this community. */
  | { op: "members"; hostDid: string }
  /** The notifications of the programme's kinds the member's agent holds for
   *  this community, addressed to `member`. */
  | { op: "list"; hostDid: string; member: string }
  /** One of them, read afresh from the agent, with the community as the wallet names it. */
  | { op: "held"; hostDid: string; member: string; recordId: string }
  /** Sign the answer as `member` and send it. */
  | {
      op: "answer";
      hostDid: string;
      member: string;
      recordId: string;
      accept: boolean;
      displayName?: string;
    };

export interface OffscreenNotificationsPageRequest {
  target: typeof OFFSCREEN_TARGET;
  type: typeof OFFSCREEN_NOTIFICATIONS_PAGE;
  vtaDid: string;
  restBaseUrl?: string;
  params: OffscreenNotificationsPageOp;
}

export type OffscreenNotificationsPageResponse = { ok: true; result: unknown } | { ok: false; error: string; code?: string };

// ─── A member's forge account for a page: `window.vtaWallet.git` ────────────
//
// `git-ns/account/link/0.1` and `git-ns/account/unlink/0.1`. A portal sign-in
// key may not sign either (`auth/oob/grant/0.3` consumer item 6), so the page
// asks and the wallet signs as the member, after asking them. As with the
// directory, the background refuses unless the page's browser-attested origin
// is the origin of `hostDid`'s `SignInPortal` (`git-page.ts`).

/** page → background, through the content script: one git operation. */
export const RUNTIME_GIT_PAGE = "vta-wallet/git-page" as const;

/** `member` is the DID the page says is signed in: a hint that picks among the
 *  identities the wallet holds for this community, never adds one. */
export type GitPageOp =
  | { op: "linkAccount"; hostDid: string; forge: string; member?: string }
  | { op: "unlinkAccount"; hostDid: string; forge: string; accountId?: string; member?: string };

export interface RuntimeGitPageRequest {
  type: typeof RUNTIME_GIT_PAGE;
  /** Overwritten by the background with the browser-attested origin. */
  origin: string;
  params: GitPageOp;
}

/** A link the wallet began: what the page follows it by. Where to authorise it,
 *  and any device code, stay in the wallet's window. */
export interface PageGitLinkView {
  linkId: string;
  expiresAt: string;
}

/** The account the wallet unlinked. */
export interface PageGitUnlinkView {
  unlinked: { forge: string; id: string; login: string };
  unlinkedAt: string;
}

export type RuntimeGitPageResponse =
  | { ok: true; result: PageGitLinkView | PageGitUnlinkView }
  | PageFailure;

// ─── A member's payment approval device for a page: `window.vtaWallet.payments` ─
//
// `payments/community/approvers/enrol/{start,finish}/0.1` (the draft
// `payments/*` family): this wallet's approver for the community becomes a
// device that approves the member's own payments with the community's cards. A
// portal sign-in key may never enrol one — the device is what guards a payment
// against that key — so the page asks, the person approves with the approver's
// gesture in the wallet's own window, and the wallet signs both documents as the
// member. The background refuses unless the page's browser-attested origin is
// the origin of `hostDid`'s `SignInPortal` (`payments-page.ts`).

/** page → background, through the content script: one payments operation. */
export const RUNTIME_PAYMENTS_PAGE = "vta-wallet/payments-page" as const;

/** `member` is the DID the page says is signed in: a hint among the identities
 *  the wallet holds for this community. `label` names the device for the
 *  member's own list (1–64 characters). */
/** `resume`: the `enrollmentId` of an enrolment this wallet holds (one a
 *  `held` answer named), to send its identical `finish` again once the member
 *  approved it on a device they already have. Nothing new is signed by the
 *  approver, and the person is not asked again. */
export type PaymentsPageOp = { op: "enrolApprover"; hostDid: string; member?: string; label?: string; resume?: string };

export interface RuntimePaymentsPageRequest {
  type: typeof RUNTIME_PAYMENTS_PAGE;
  /** Overwritten by the background with the browser-attested one. */
  origin: string;
  params: PaymentsPageOp;
}

/** The device the community bound, as the member's own list shows it. */
export interface PagePaymentApproverView {
  approverDid: string;
  label?: string;
  enrolledAt: string;
}

/** The community holds the enrolment until one of the member's existing
 *  approval devices approves it (`enrol/finish` rule 7). The page shows the
 *  `step-up` link built from `stepUpHandoff` (to the community, VTI-LNK-127),
 *  and calls `enrolApprover` again with `resume: enrollmentId` once the member
 *  says they approved it there. The wallet keeps the enrolment until
 *  `heldUntil`. */
export interface PagePaymentApproverHeld {
  held: {
    enrollmentId: string;
    stepUpHandoff: { handle: string; expiresAt: string; show: string };
    heldUntil: string;
  };
}

export type PagePaymentApproverResult = PagePaymentApproverView | PagePaymentApproverHeld;

export type RuntimePaymentsPageResponse = { ok: true; result: PagePaymentApproverResult } | PageFailure;

// ─── A member's elections for a page: `window.vtaWallet.elections` ─────────
//
// The community's portal lists and shows its elections, and asks the wallet to
// take the member's ticket or to vote. The page is the community's own code and
// knows who is signed in, so it never sees a choice: the ballot is filled in
// the wallet's own window, built and signed by the member's VTA under a key
// made for that cast alone, and sent by the wallet to the ballot box — never
// through the community (VTI-VOT-001 – 004; `elections-page.ts`). As with the
// directory and git channels, the background refuses unless the page's
// browser-attested origin is the origin of `hostDid`'s `SignInPortal`.

/** page → background, through the content script: one elections operation. */
export const RUNTIME_ELECTIONS_PAGE = "vta-wallet/elections-page" as const;

/** `member` is the DID the page says is signed in: a hint that picks among the
 *  identities the wallet holds for this community, never adds one.
 *
 *  `memberOf` opens an election the community lists to nobody but its managers
 *  and the party it is put to: one whose credential roll names a party that is
 *  itself a member of the community (VTI-VOT-015, VTI-VOT-017). The member
 *  learns of it from outside the community's list — from a link, for now — and
 *  the page passes on the party the link names. Nothing is presented on the
 *  page's say-so: the wallet first reads the election without presenting, and
 *  presents the member's credential issued by exactly `memberOf` only after the
 *  member chose to in the wallet's own window (VTI-VOT-016). */
export type ElectionsPageOp =
  | { op: "list"; hostDid: string; member?: string }
  | { op: "show"; hostDid: string; electionId: string; member?: string; memberOf?: string }
  | { op: "takeTicket"; hostDid: string; electionId: string; member?: string; memberOf?: string }
  | { op: "takeTickets"; hostDid: string; electionIds: string[]; member?: string }
  | { op: "vote"; hostDid: string; electionId: string; member?: string; memberOf?: string }
  | { op: "checkVote"; hostDid: string; electionId: string; member?: string; memberOf?: string };

export interface RuntimeElectionsPageRequest {
  type: typeof RUNTIME_ELECTIONS_PAGE;
  /** Overwritten by the background with the browser-attested origin. */
  origin: string;
  params: ElectionsPageOp;
}

/** One election as the community lists it to the member (`vtc/elections/list/0.5`). */
export interface PageElection {
  electionId: string;
  title?: string;
  state: string;
  votingOpensAt: string;
  votingClosesAt: string;
  binding: boolean;
  /** Whether the community has issued the member's ticket. The community
   *  knows this already; whether the member has voted is never told the page. */
  ticketHeld: boolean;
}

/** A question as the page may show it: what is asked, never an answer. */
export interface PageElectionQuestion {
  key: string;
  type: "choice" | "ranking" | "score" | "text";
  text?: string;
  options: { key: string; label?: string }[];
  optional: boolean;
  minSelections?: number;
  maxSelections?: number;
  partial?: boolean;
  min?: number;
  max?: number;
  maxLength?: number;
}

/** One election as the community shows it to the member (`vtc/elections/show/0.6`),
 *  without the voting parameters, the trustees' ceremony or the board's checkpoints. */
export interface PageElectionView {
  electionId: string;
  title?: string;
  description?: string;
  state: string;
  secrecy: string;
  registrationOpensAt: string;
  votingOpensAt: string;
  votingClosesAt: string;
  binding: boolean;
  questions: PageElectionQuestion[];
  /** What the community publishes about how the election is run (VTI-VOT-090). */
  disclosure: {
    ballotBox: string;
    ballotBoxOperator: string;
    sameOperator: boolean;
    boardVisibility: string;
    revote: string;
    auditors: string[];
    /** Under a credential roll, whose membership credential admits a voter
     *  (voting/_shared/0.4 `RollCredentialDisclosure`, VTI-VOT-090): the portal
     *  tells the member, before a ticket, that taking one shows the community
     *  their membership of that party. Absent under any other rule. */
    rollCredential?: {
      memberOf: string;
      memberOfKind: "thisCommunity" | "communityGroup" | "memberParty";
      memberOfName?: string;
    };
  };
  /** The manifest's `textReleaseThreshold`: counted ballots before any written
   *  answer is released. As low as 1 (VTI-VOT-065); below 10 a written answer
   *  may identify who wrote it, and the wallet warns before a ticket and on the
   *  ballot (VTI-VOT-090). */
  textReleaseThreshold?: number;
  ticketsIssued?: number;
  /** The certified result, once the community has certified it. */
  certified?: { certifiedAt: string; result: unknown };
}

/** After `takeTicket`: the member holds a ticket. `taken` is false when their
 *  agent already held it. */
export interface PageTicketView {
  ticketHeld: true;
  taken: boolean;
}

/** One election of a `takeTickets` call, and what came of it. The community
 *  knows all of this already — it issued the tickets — so the page learns
 *  nothing it could not read from `list`.
 *
 *  - `taken`: the wallet took the ticket now.
 *  - `held`: the member held it already; nothing was asked.
 *  - `unavailable`: the community shows the member no such election, or shows
 *    it only to the members of a party (VTI-VOT-015) — take that one alone,
 *    with `takeTicket` and its `memberOf`.
 *  - `notEligible`: its roll admits holders of a membership credential the
 *    member does not hold.
 *  - `failed`: the community refused, or could not be reached; `error` says why. */
export interface PageBatchTicket {
  electionId: string;
  outcome: "taken" | "held" | "unavailable" | "notEligible" | "failed";
  /** With `failed`: the message, and its code as a rejection would carry it. */
  error?: string;
  code?: PageErrorCode;
}

/** After `takeTickets`: each election asked for, in the order asked. */
export interface PageTicketsView {
  tickets: PageBatchTicket[];
}

/** After `vote`. The page learns only that the wallet's window closed, and
 *  whether a ticket had to be taken first — never whether a vote was cast, and
 *  never a choice: the outcome is shown in the wallet's own window. */
export interface PageVoteView {
  ticketTaken: boolean;
}

/** After `checkVote`: nothing. The check's answer — and whether the member
 *  voted at all — is shown only in the wallet's own window (VTI-VOT-053). */
export type PageCheckVoteView = Record<string, never>;

/** An election the member's agent holds a notification of (VTI-NTF-063), as
 *  the page may show it until the member opens it: the community's identifier
 *  for it, the party it is put to, the period the notification states and
 *  whether it was withdrawn — nothing of the election itself. Elections the
 *  community's list shows the member are in `elections`; one it does not list
 *  (put to a party that is itself a member of the community, VTI-VOT-015) is
 *  opened with `show` by its id, and the wallet reads it as that party's member. */
export interface PageNotifiedElection {
  electionId: string;
  /** The DID the election is put to: under a credential roll, the party whose
   *  members may take part (`roll.memberOf`). */
  audience: string;
  status: "available" | "withdrawn";
  votingOpensAt?: string;
  votingClosesAt?: string;
}

export type RuntimeElectionsPageResponse =
  | {
      ok: true;
      result:
        | { elections: PageElection[]; notified: PageNotifiedElection[] }
        | PageElectionView
        | PageTicketView
        | PageTicketsView
        | PageVoteView
        | PageCheckVoteView;
    }
  | PageFailure;

/** console → background: open an election the member holds a notification of,
 *  from the wallet's own notifications view (VTI-NTF-063). Only the record is
 *  named: the community, the election, the member and the party all come from
 *  the notification as the VTA holds it. `present`: the member chose, on the
 *  console, to present their membership credential issued by the
 *  notification's audience (VTI-VOT-016). Never page-reachable. */
export const RUNTIME_NOTIFIED_ELECTION = "vta-wallet/notified-election" as const;

export interface RuntimeNotifiedElectionRequest {
  type: typeof RUNTIME_NOTIFIED_ELECTION;
  params: { contextId: string; recordId: string; present?: boolean };
}

/** What opening a notified election came to. */
export type NotifiedElectionOutcome =
  /** Read. `presented`: the read presented the member's membership. */
  | { kind: "shown"; election: PageElectionView; presented: boolean; community: string; member: string; audience: string }
  /** The wallet may not reach the community yet: the console asks, in a click. */
  | { kind: "needsReach"; origin: string; community: string }
  /** The community shows the election only to the audience's members: reading
   *  it presents the member's membership credential issued by `audience`, and
   *  the member decides first. `held`: whether they hold one at all. */
  | { kind: "needsPresent"; audience: string; held: boolean; community: string; member: string };

export type RuntimeNotifiedElectionResponse =
  | { ok: true; result: NotifiedElectionOutcome }
  | { ok: false; error: string; code?: string };

export const PAGE_FACING_RUNTIME_TYPES = [
  RUNTIME_LOGIN,
  RUNTIME_LOGIN_DIDCOMM,
  RUNTIME_APPROVE_SESSION_STEP_UP,
  RUNTIME_API_GET,
  RUNTIME_API_POST,
  RUNTIME_MEDIATOR_STATUS,
  RUNTIME_SIGN_TRUST_TASK,
  RUNTIME_VAULT_PROXY_LOGIN_PAGE,
  RUNTIME_WALLET_PROFILE,
  RUNTIME_VAULT_LIST_PAGE,
  RUNTIME_REQUEST_TASK,
  RUNTIME_DISCLOSE,
  RUNTIME_APPROVER_IDENTITY,
  RUNTIME_APPROVE_STEP_UP,
  RUNTIME_ATTEST_APPROVER,
  RUNTIME_APPROVE_DECISION,
  RUNTIME_ROOMS_PAGE,
  RUNTIME_DIRECTORY_PAGE,
  RUNTIME_GIT_PAGE,
  RUNTIME_PAYMENTS_PAGE,
  RUNTIME_ELECTIONS_PAGE,
  RUNTIME_NOTIFICATIONS_PAGE,
  // Not a provider method: the content script's own click listener sends it
  // (`trigger-link-click.ts`). Listed so the background takes the activation
  // origin from the browser, never from the body (VTI-LNK-056).
  RUNTIME_TRIGGER_LINK,
  // Not a provider method either: the same listener, reporting the number the
  // portal shows after that click (C11). Its origin is the browser's too.
  RUNTIME_TRIGGER_LINK_NUMBER,
  // Not a provider method: the trigger-link listener asking whether a wallet is
  // connected. Listed so a content script may send it at all.
  RUNTIME_WALLET_READY,
] as const;


// ─── Wallet sign-in from a trigger link (VTI spec 7a; sign-in contract C3) ───
//
// Three hops, and only the first touches a page:
//
//   content script ──RUNTIME_TRIGGER_LINK──▶ background
//       The person clicked a link that parses as a trigger link. Carries the
//       link and the origin the content script read at the click; the
//       background replaces the origin with the browser-attested one, parses
//       the link again, stores both in `chrome.storage.session` under a fresh
//       flow id, and opens the sign-in window. Nothing is answered to the page.
//
//   sign-in window ──RUNTIME_SIGN_IN_STEP──▶ background ──OFFSCREEN_SIGN_IN_STEP──▶ offscreen
//       One message per step the person takes. The window names only the flow
//       id and what the person chose or typed; the link and the origin are
//       added by the background from its own record, so an extension page
//       cannot re-point a flow at another origin. The offscreen document runs
//       the protocol and holds `K_a`, in memory only, for the flow's life.
//
//   content script ──RUNTIME_TRIGGER_LINK_NUMBER──▶ background ──OFFSCREEN_SIGN_IN_PAGE_NUMBER──▶ offscreen
//       After the click, the content script watches the page for the number
//       the portal shows once the request is claimed: the element carrying
//       `data-oob-request-id` (the link's `_id`) and `data-oob-match-number`
//       (contract C11). The background hands it to the flow whose link has
//       that id and whose click came from the same attested origin; the flow
//       proves with it, so the person does not type it. The community still
//       checks the number. Nothing is answered to the page.

export interface RuntimeTriggerLinkRequest {
  type: typeof RUNTIME_TRIGGER_LINK;
  link: string;
  /** Overwritten by the background with the attested `sender.origin`. */
  origin: string;
  /** The clicked code's `data-oob-intent`: `join` when the page offered it
   *  as a way to join rather than to sign in. A page's word, so it only
   *  changes what the wallet offers the person — never what it sends. */
  intent?: "join";
}

export interface RuntimeTriggerLinkNumberRequest {
  type: typeof RUNTIME_TRIGGER_LINK_NUMBER;
  /** The link's `_id`, as the page's `data-oob-request-id` names it. */
  requestId: string;
  /** Two digits, as the page's `data-oob-match-number` shows them. */
  matchNumber: string;
  /** Overwritten by the background with the attested `sender.origin`. */
  origin: string;
}

/** background → offscreen: the portal's number for a held flow (C11). */
export const OFFSCREEN_SIGN_IN_PAGE_NUMBER = "offscreen/sign-in-page-number" as const;

export interface OffscreenSignInPageNumberRequest {
  target: typeof OFFSCREEN_TARGET;
  type: typeof OFFSCREEN_SIGN_IN_PAGE_NUMBER;
  flowId: string;
  matchNumber: string;
}

/** sign-in window → background, and background → offscreen. */
export const RUNTIME_SIGN_IN_STEP = "vta-wallet/sign-in-step" as const;
export const OFFSCREEN_SIGN_IN_STEP = "offscreen/sign-in-step" as const;

/** What the person did. `prepare` is the window opening. */
export type SignInStep =
  | { step: "prepare" }
  /** Unknown DID hosting service: the person agreed to use it, as `did` (one
   *  of the `join-hosting` candidates). Records it in the vault the way the
   *  legacy first-use prompt does, then the flow goes on to `confirm`. */
  | { step: "join"; did: string }
  /** Unknown community (VTC): the person asked what it requires. The wallet
   *  fetches its join manifest as a throwaway key, saying nothing of who is
   *  asking. */
  | { step: "join-manifest" }
  /** A community the person is already a member of, reached from its join
   *  page (`confirm` with `joinOffered`): they chose to join with a new
   *  identity instead of signing in. Reads the join manifest, as
   *  `join-manifest` does, and answers `join-apply`. */
  | { step: "join-new" }
  /** Unknown community: the person sent a join request as `did` (one of the
   *  `join-apply` candidates), or as a new identity their agent sets up for
   *  this community on the hosting server `serverId` (one of `join-apply`'s
   *  `newIdentity.servers`), with their answers to what it asked. */
  | ({
      step: "join-submit";
      attributes: Array<{ type: string; value: string }>;
      registryConsent: boolean;
    } & ({ did: string } | { newIdentity: { serverId: string } }))
  /** `agentDid` is the agent holding the entry, as the confirm screen listed
   *  it: entry ids are an agent's own, so two agents may both have one. The
   *  flow accepts only a pair it listed. */
  | { step: "claim"; entryId: string; agentDid?: string }
  | { step: "prove"; enteredNumber: string }
  /** The community's signed name differs from the wallet's record and the
   *  person chose to call it that in their wallet: the record is renamed and
   *  the sign-in goes on (with the page's number, when it has it). */
  | { step: "adopt-name" }
  | { step: "grant-digest" }
  /** The devices the person may approve on instead of this browser (their
   *  phone): `uv-approvers`. */
  | { step: "uv-approvers" }
  /** Approve: the PRF output of the wallet passkey's ceremony, bound to the
   *  grant digest. It unseals this browser's UV key for the one decision and
   *  is not kept. */
  | { step: "respond"; decision: "approve"; prfOutputB64u: string }
  /** Approve with the PIN (`vtaPin`). `setPin`: enrol it first, as this
   *  browser's way of approving at the agent. The PIN is used to derive the
   *  proof and is not kept. */
  | { step: "respond"; decision: "approve"; pin: string; setPin?: true }
  /** Approve on the person's phone (`remoteApprover`). `approver`: enrol that
   *  phone first. Sent again, unchanged but without `approver`, to poll while
   *  the answer is `uv-pending`. */
  | { step: "respond"; decision: "approve"; remote: true; approver?: string }
  | { step: "respond"; decision: "decline" }
  | { step: "cancel" };

export type RuntimeSignInStepRequest = { type: typeof RUNTIME_SIGN_IN_STEP; flowId: string } & SignInStep;

export type OffscreenSignInStepRequest = {
  target: typeof OFFSCREEN_TARGET;
  type: typeof OFFSCREEN_SIGN_IN_STEP;
  flowId: string;
  vtaDid: string;
  restBaseUrl?: string;
  /** Present on `prepare` only, from the background's own record. */
  link?: string;
  origin?: string;
  /** Present on `prepare` only: the person pasted the code into the wallet,
   *  so there is no page and `origin` is absent by design (VTI-LNK-105 has
   *  nothing to compare). Never inferred from a missing `origin`. */
  pasted?: true;
  /** Present on `prepare` only, when `origin` is pinned to a relying party
   *  (`origin-pin.ts`, M5): that DID. The flow names it on the confirm screen
   *  when the link's community is a different one, so a changed pairing gets
   *  the loud prompt the page-bridge logins give it. */
  pinnedDid?: string;
  /** Present on `prepare` only: the page offered the code as a way to join. */
  intent?: "join";
  /** Present on `prepare` only: every agent this wallet is onboarded to, from
   *  the background's own record. The flow looks for an identity at the
   *  community at each of them, so the person never has to switch the active
   *  agent to sign in with an identity another one holds. `vtaDid` (the active
   *  agent) is still the one a join or a new identity goes to. */
  agents?: Array<{ vtaDid: string; restBaseUrl?: string }>;
} & SignInStep;

/** background → offscreen: one step of a key authorization's approval
 *  (`key-authorization-flows.ts`), relayed from the sign-in window. */
export const OFFSCREEN_KEY_AUTHORIZATION_STEP = "offscreen/key-authorization-step" as const;

export type OffscreenKeyAuthorizationStepRequest = {
  target: typeof OFFSCREEN_TARGET;
  type: typeof OFFSCREEN_KEY_AUTHORIZATION_STEP;
  flowId: string;
  vtaDid: string;
  restBaseUrl?: string;
  /** Present on `prepare` only, from the background's own record. */
  request?: { origin: string; asDid: string; envelope: Record<string, unknown> };
} & SignInStep;

/** The step's answer for the window, and — once signed — the authorization
 *  for the page, which the background keeps from the window. */
export type OffscreenKeyAuthorizationStepResponse =
  | { ok: true; result: SignInStepResult; signedEnvelope?: Record<string, unknown> }
  | { ok: false; error: string };

/** offscreen → background: open the sign-in window to have the person verify
 *  themselves for one approval the agent signs as a held identity
 *  (`approval-uv-flows.ts`; VTI-KEY-089, `vault/sign-trust-task/0.4` item 7a).
 *  Only the offscreen document sends it. The window's steps come back as
 *  {@link RUNTIME_SIGN_IN_STEP} and are relayed as
 *  {@link OFFSCREEN_APPROVAL_UV_STEP}; closing it cancels the flow. */
export const RUNTIME_APPROVAL_UV_OPEN = "vta-wallet/approval-uv-open" as const;

export type RuntimeApprovalUvOpenRequest = {
  type: typeof RUNTIME_APPROVAL_UV_OPEN;
  flowId: string;
};

export type RuntimeApprovalUvOpenResponse = { ok: true } | { ok: false; error: string };

/** background → offscreen: one step of an approval's user verification,
 *  relayed from the sign-in window. */
export const OFFSCREEN_APPROVAL_UV_STEP = "offscreen/approval-uv-step" as const;

export type OffscreenApprovalUvStepRequest = {
  target: typeof OFFSCREEN_TARGET;
  type: typeof OFFSCREEN_APPROVAL_UV_STEP;
  flowId: string;
} & SignInStep;

export type OffscreenApprovalUvStepResponse =
  | { ok: true; result: SignInStepResult }
  | { ok: false; error: string };

/** How this browser approves sign-ins at an agent: the kind of UV key the
 *  agent holds for it. */
export type SignInUvMethod = "prfSealedKey" | "vtaPin" | "remoteApprover";

/** A device that may approve for this browser (the person's phone). */
export interface SignInUvApproverView {
  did: string;
  displayName?: string;
  formFactor?: string;
}

/** One identity the member can sign in as: a `didSelfIssued` vault entry
 *  that targets the community. */
export interface SignInIdentityView {
  entryId: string;
  did: string;
  label: string;
  /** The agent (VTA) that holds this identity's entry and signs as it. */
  agentDid: string;
}

/** A DID the member's agent hosts, offered when they start using a DID
 *  hosting service (`join-hosting`). */
/** A new identity the agent can set up for one community. `servers` empty:
 *  it has no DID hosting server to publish one through. */
export interface SignInNewIdentityView {
  contextId: string;
  servers: Array<{ id: string; label?: string }>;
}

export interface SignInPersonaView {
  did: string;
  contextId: string;
  /** Labels of the vault entries this DID already signs in to, so the person
   *  can see when one identity would link two communities. */
  usedAt?: string[];
}

/** One attribute a community asks an applicant for. Self-asserted. */
export interface SignInJoinAttributeView {
  type: string;
  required: boolean;
  /** The community's reason, in its words. */
  purpose?: string;
}

/** What the window shows. Every variant is a screen. */
export type SignInStepResult =
  /** A refusal, with the VTI-LNK-021 message. A refusal about the contact's
   *  DID document or the page (not a link field) also carries `detail`, for
   *  the window's "Details" line only. */
  | {
      kind: "refused";
      outcome: "update" | "expired" | "unreachable" | "invalid";
      message: string;
      detail?: SignInRefusalDetail;
    }
  /** VTI-LNK-101: not one of this wallet's communities. Nothing was sent to
   *  it. `contactLabel` is the unverified domain label (VTI-LNK-050);
   *  `portalOrigin` is present when its DID document verified and the link was
   *  clicked on its portal. */
  | { kind: "not-member"; contactLabel?: string; portalOrigin?: string }
  /** An unknown site whose verified DID document says it is a DID hosting
   *  service (`WebVHHosting`): "Use <host> to host your DIDs?". Nothing has
   *  been sent to it. `identities` are the DIDs the member's agent hosts. */
  | { kind: "join-hosting"; host: string; portalOrigin: string; identities: SignInPersonaView[] }
  /** An unknown site whose verified DID document says it is a community
   *  (`VTCRest`): "Join <host>?". Nothing has been sent to it. */
  | { kind: "join-community"; host: string; portalOrigin: string }
  /** The community's join manifest, as far as this wallet can apply under it.
   *  Only the anonymous manifest request has been sent. `displayName` is the
   *  community's own name for itself (unverified). */
  | {
      kind: "join-apply";
      host: string;
      portalOrigin: string;
      displayName?: string;
      /** `automatic`: admitted on the spot. `review`: an administrator decides. */
      admission: "automatic" | "review";
      attributes: SignInJoinAttributeView[];
      /** What the community's directory would show about the person, and to
       *  whom, in plain sentences (VTI-DIR-130), and the digest naming that
       *  statement. Absent when the community states none. */
      directory?: { lines: string[]; statementDigest: string };
      identities: SignInPersonaView[];
      /** The agent can set up a new identity for this community: a context of
       *  its own (`contextId`) holding one new DID, published through one of
       *  `servers`. Absent when the agent would not say which servers it
       *  publishes through (it is not one this wallet administers). */
      newIdentity?: SignInNewIdentityView;
    }
  /** The community asks for evidence this wallet cannot provide (a
   *  credential, an invitation, vetting), or takes no members. The flow has
   *  ended; nothing about the person was sent. */
  | {
      kind: "join-elsewhere";
      host: string;
      portalOrigin: string;
      reason: "not-accepting" | "needs-more";
      needs: string[];
      displayName?: string;
    }
  /** The request was sent and is waiting on the community (`refer`), or it
   *  wants more evidence (`requestMore`, `needs`). The flow has ended; no
   *  sign-in document was sent. */
  | { kind: "join-pending"; host: string; portalOrigin: string; needs?: string[] }
  /** C3 step 5: "Sign in to <name> at <portal origin>?" `changedFromDid` is
   *  the community this origin was pinned to by an earlier sign-in, when the
   *  link names a different one (M5): the window warns, and does not skip the
   *  screen for a single identity. `alreadyMember`: the person asked to join,
   *  and the community answered that the identity they applied as is already
   *  one of its members (`submit:alreadyMember`) — the window says so, and does
   *  not skip the screen either. */
  | {
      kind: "confirm";
      communityName: string;
      portalOrigin: string;
      identities: SignInIdentityView[];
      changedFromDid?: string;
      alreadyMember?: true;
      /** The code came from the community's join page (`data-oob-intent`):
       *  the window does not skip the screen, and offers `join-new` beside
       *  signing in. */
      joinOffered?: true;
      /** The code was pasted into the wallet, not clicked on the portal: the
       *  window does not skip the screen, and says so. */
      pasted?: true;
      /** How many of the wallet's agents could not be asked for their
       *  identities here. An identity one of them holds is missing from the
       *  list, so the window does not skip the screen, and says so. */
      unreachableAgents?: number;
    }
  /** After the claim: type the number. `nameMismatch` is the community's own
   *  name for itself when it differs from this wallet's record (VTI-LNK-104).
   *  `audience` is the session the website asked for, from the community's
   *  signed step 1: its member portal, or its operator console (`admin`). */
  | {
      kind: "enter-number";
      nameMismatch?: string;
      /** The record could not be renamed (`adopt-name`); why, to show. */
      adoptFailed?: string;
      /** Epoch ms. */ decisionDeadline: number;
      audience: "member" | "admin";
    }
  /** Step 2: where the request came from (base design §14 step 11). */
  | {
      kind: "review";
      location: string;
      browser: string;
      os: string;
      createdAt: string;
      network: "same" | "different" | "unknown";
      identifiedAs: string;
      /** As step 1's; step 2 repeats it, and the grant's digest covers it. */
      audience: "member" | "admin";
      /** Epoch ms: step 1's decision deadline, for the countdown when the
       *  number came from the page and no number screen was shown. */
      decisionDeadline: number;
      /** The task families approving also lets that browser sign as the
       *  member, for the session (auth/oob/grant/0.3). Absent: none. */
      signingScope?: string[];
      /** How this browser approves at the member's agent. Absent: not set up
       *  yet — the first approval sets it up. */
      uvMethod?: SignInUvMethod;
      /** The identity separates its keys by role (key assurance level 2 or
       *  3), so the grant is signed through `vault/sign-trust-task/0.4`, whose
       *  remote approval the agent does not serve yet: the phone is not
       *  offered. */
      remoteUnavailable?: true;
      /** The approval goes through `vault/sign-trust-task/0.4`, where a PIN
       *  shorter than six is refused at use (decision/0.3 producer item 4):
       *  the PIN screen holds Approve until it has six. Absent: the earlier
       *  path, where a PIN set before the floor still approves. */
      pinMinimum?: true;
    }
  /** A community console asks the member's identity to authorize a key it
   *  holds (`auth/signing-key/authorize`): once enrolled, the key acts as the
   *  member at that community until it lapses. Approved like a sign-in, with
   *  the same UV method (`key-authorization-flows.ts`). */
  | {
      kind: "key-review";
      /** The browser-attested origin of the page that asked. */
      origin: string;
      /** The identity the key would act as. */
      identity: string;
      signingKeyDid: string;
      /** The key's last eight characters, 4 + 4: what the member's phone shows
       *  for the same key. */
      keyFingerprint: string;
      /** The device the console says holds the key, as it says it. */
      deviceLabel?: string;
      /** Epoch ms: when the key's authority ends. Absent: until revoked. */
      keyExpiresAt?: number;
      uvMethod?: SignInUvMethod;
    }
  /** An approval the agent signs as a held identity only on the person's
   *  user verification of exactly that document (VTI-KEY-089,
   *  `vault/sign-trust-task/0.4` item 7a): an approving step-up answer or
   *  decision. The approval itself was already given on its own prompt; this
   *  is the person confirming it is them (`approval-uv-flows.ts`). */
  | {
      kind: "approval-review";
      /** The identity the agent signs as. */
      identity: string;
      /** Who the signed approval is for. */
      recipient: string;
      /** What is approved, in words. */
      what: string;
      /** The document's registry slug and version, e.g.
       *  `auth/step-up/approve-response/0.8`. */
      documentType: string;
      /** Epoch ms: the approval's `expiresAt`, or the flow's cap. The window
       *  closes itself then; the flow ends and signs nothing. */
      decisionDeadline: number;
      uvMethod?: SignInUvMethod;
    }
  /** What the passkey ceremony for the grant is bound to: base64url of the
   *  UTF-8 bytes of the grant digest string D (contract C9). */
  | {
      kind: "uv-challenge";
      challenge: string;
      /** The VTA the flow signs at: the wallet record a first approval
       *  encrypts at rest, when the wallet has no passkey yet. */
      vtaDid: string;
    }
  /** The phones this browser may approve on (`uv-approvers`). `error`: the
   *  agent could not be asked; the list is then empty. */
  | { kind: "uv-approvers"; approvers: SignInUvApproverView[]; error?: string }
  /** The PIN was not accepted: `attemptsRemaining` wrong PINs are left before
   *  it locks, or it is locked until `lockedUntil` (epoch ms). The flow is
   *  still open; the person may try again or decline. */
  | { kind: "uv-pin"; attemptsRemaining?: number; lockedUntil?: number; tooShort?: true }
  /** The person's phone has been asked and has not answered. `matchCode` is
   *  what the phone shows beside the request; `expiresAt` (epoch ms) is when
   *  the ask lapses. Poll by sending the same `respond` again. */
  | { kind: "uv-pending"; matchCode?: string; expiresAt?: number }
  /** `agentDid`: the agent that signed the decision (the one holding the
   *  identity), for the background's origin pin. */
  | { kind: "done"; decision: "approve" | "decline"; status: string; agentDid?: string }
  /** The community — or the member's own VTA — refused with a stable code
   *  (R3.7). `stage`, `party` and `cause` say where, for the window's
   *  "Details" line and the background's console; they never change what the
   *  flow does, and none carries link content, a key or a message body. */
  | {
      kind: "failed";
      code: string;
      message: string;
      /** Which exchange failed. */
      stage?: SignInFailureStage;
      /** Who refused: the community, the member's own VTA, or this wallet
       *  (a reply or signed document that did not check out). */
      party?: SignInFailureParty;
      /** The underlying stable code, or error name, when `code` is the
       *  generic one and something more specific is known. */
      cause?: string;
      /** A DID hosting service refused the proof (`auth/oob:notAuthorized`):
       *  the member's DID is not on its access list yet. The window shows the
       *  DID to send to the service's operator. */
      unlisted?: { host: string; did: string };
      /** What the wallet checked, for `domain-not-linked`. */
      detail?: SignInRefusalDetail;
    };

/** Why a sign-in was refused, when the cause is the contact's DID document or
 *  the page the code was on rather than a link field (VTI-LNK-021 forbids
 *  naming a failing link field). Shown in the window's "Details" so an
 *  operator can fix it; never logged and never in the message (VTI-LNK-073).
 *  - `did-document-unverified`: `did` could not be resolved or verified.
 *  - `unsupported-vid`: no resolver for `method`.
 *  - `no-portal-service` / `no-common-transport`: `service` is missing from
 *    `did`'s document, or listed with no usable endpoint (`unusable`).
 *  - `wrong-origin`: `pageOrigin` is not `portalOrigin`.
 *  - `from-not-allowed`: `method` is not accepted for sign-in.
 *  - `domain-not-linked`: `portalOrigin` is not linked to `did`. */
export interface SignInRefusalDetail {
  reason:
    | "did-document-unverified"
    | "unsupported-vid"
    | "no-portal-service"
    | "no-common-transport"
    | "wrong-origin"
    | "from-not-allowed"
    | "domain-not-linked";
  did?: string;
  method?: string;
  service?: string;
  unusable?: true;
  pageOrigin?: string;
  portalOrigin?: string;
}

/** Where in the flow a sign-in failed. `domain-linkage` is the wallet
 *  checking a domain-linked community's website (its DID Configuration);
 *  `identify` and `grant` are the member's VTA signing; `claim`, `prove` and
 *  `respond` are the exchanges with the community. */
export type SignInFailureStage = "domain-linkage" | "join-identity" | "join" | "join-manifest" | "join-sign" | "join-submit" | "claim" | "identify" | "prove" | "grant-digest" | "enrol-uv" | "grant" | "respond";
export type SignInFailureParty = "community" | "vta" | "wallet";

export type RuntimeSignInStepResponse =
  | { ok: true; result: SignInStepResult }
  | { ok: false; error: string };

// ── How this browser approves sign-ins (settings) ───────────────────────────
//
// The options page's "Sign-in approval" section: per agent, which kind of UV
// key it holds for this browser, and changing it (a new PIN, a switch to the
// phone or to a PIN). Options page → background → offscreen, which holds the
// sessions and derives the PIN's key.
//
// NOT page-facing: absent from `PAGE_FACING_RUNTIME_TYPES` and `content.ts`,
// gated on `sender.url` in the background (`isExtensionPageSender`) and again
// in the offscreen document. A PIN crosses it.

export const RUNTIME_UV_SETTINGS = "vta-wallet/uv-settings" as const;
export const OFFSCREEN_UV_SETTINGS = "offscreen/uv-settings" as const;

export type UvSettingsOp =
  /** Every agent this wallet is onboarded to, and its method. */
  | { op: "status" }
  /** The phones that may approve for this browser at `vtaDid`. */
  | { op: "approvers"; vtaDid: string }
  /** Set a new PIN. Replacing a UV key needs the current one's approval: the
   *  current PIN, or — replacing the passkey's key — `prfOutputB64u`, the PRF
   *  output of a passkey ceremony the settings page ran for this change. */
  | { op: "use-pin"; vtaDid: string; newPin: string; currentPin?: string; prfOutputB64u?: string }
  /** Approve on `approver` from now on. Replacing needs approval as above. */
  | { op: "use-phone"; vtaDid: string; approver: string; currentPin?: string; prfOutputB64u?: string }
  /** The phone approves this browser now, so it approves the change: ask it
   *  (the agent rings it and answers with a match code). One heartbeat; the
   *  page polls with `remote-change-poll`. */
  | ({ op: "remote-change-start"; vtaDid: string } & (
      | { to: "vtaPin"; newPin: string }
      | { to: "remoteApprover"; approver: string }
    ))
  /** The started change's identical heartbeat, once more. */
  | { op: "remote-change-poll"; vtaDid: string }
  /** Stop waiting on the phone. Nothing is sent to the agent. */
  | { op: "remote-change-cancel"; vtaDid: string };

export interface UvSettingsAgent {
  vtaDid: string;
  /** Absent: not set up; the first sign-in approval does. */
  method?: SignInUvMethod;
  /** `remoteApprover`: the phone. */
  approver?: string;
}

export type UvSettingsResult =
  | { op: "status"; agents: UvSettingsAgent[] }
  | { op: "approvers"; approvers: SignInUvApproverView[] }
  | { op: "use-pin" | "use-phone"; agent: UvSettingsAgent }
  /** The phone has not answered. `matchCode`: what the phone shows beside
   *  the request; `expiresAt`: when it lapses, epoch ms. */
  | { op: "remote-change-pending"; matchCode?: string; expiresAt?: number }
  | { op: "remote-change-done"; agent: UvSettingsAgent }
  | { op: "remote-change-cancelled" };

export type RuntimeUvSettingsRequest = { type: typeof RUNTIME_UV_SETTINGS } & UvSettingsOp;

/** `code`: the agent's refusal (`uvPinWrong` with `attemptsRemaining`,
 *  `uvKeyLocked` with `lockedUntil` in epoch ms). */
export type RuntimeUvSettingsResponse =
  | { ok: true; result: UvSettingsResult }
  | { ok: false; error: string; code?: string; attemptsRemaining?: number; lockedUntil?: number };

export type OffscreenUvSettingsRequest = {
  target: typeof OFFSCREEN_TARGET;
  type: typeof OFFSCREEN_UV_SETTINGS;
  /** The agents this wallet is onboarded to, from the background's record. */
  agents: Array<{ vtaDid: string; restBaseUrl?: string }>;
} & UvSettingsOp;

// ── Room files ───────────────────────────────────────────────────────────────
//
// The console puts a file in a room, or gets one out. The offscreen document
// does all of it — asks the VTA for the presentations and the file's key, seals
// or opens with `@openvtc/vti-rooms-wasm`, and talks to the room's host
// directly, signed by the wallet's DID — and the console sends intents and
// bytes and receives progress and plaintext. **The file key never crosses this
// boundary:** CI fails the build if `rooms/keys/file-key` appears in any bundle
// but the offscreen document's.
//
// Operator surface, like `RUNTIME_MANAGER_TASK`: NOT page-facing, absent from
// `content.ts`, gated on `sender.url` in the background and again in the
// offscreen document.

/**
 * console → background, before a transfer: where is this host, may the wallet
 * reach it, and which agent acts. Also makes sure the offscreen document is up
 * for the port that follows.
 *
 * Asked twice: once when the pane learns the host, so a click can request the
 * host permission as its *first* act (`requestOriginPermission` must be reached
 * with the gesture still live), and again just before connecting, because the
 * offscreen document may have gone in between.
 */
export const RUNTIME_ROOM_FILES_PREPARE = "vta-wallet/room-files-prepare" as const;
export const OFFSCREEN_ROOM_HOST_ENDPOINT = "offscreen/room-host-endpoint" as const;

export interface RuntimeRoomFilesPrepareRequest {
  type: typeof RUNTIME_ROOM_FILES_PREPARE;
  hostDid: string;
}

export interface RoomFilesPrepared {
  /** The host's dispatcher URL, from its DID document. */
  endpoint: string;
  /** Whether the wallet already holds a host permission for the endpoint's origin. */
  granted: boolean;
  /** The agent whose presentations and keys the transfer uses. */
  vtaDid: string;
  restBaseUrl?: string;
}

export type RuntimeRoomFilesPrepareResponse = { ok: true; result: RoomFilesPrepared } | { ok: false; error: string; code?: string };

export interface OffscreenRoomHostEndpointRequest {
  target: typeof OFFSCREEN_TARGET;
  type: typeof OFFSCREEN_ROOM_HOST_ENDPOINT;
  hostDid: string;
}

/** `code` is `noTrustTaskService` when the host's DID document advertises no
 *  Trust-Task HTTPS endpoint — matched by code, never by message (R3.7). */
export type OffscreenRoomHostEndpointResponse = { ok: true; endpoint: string } | { ok: false; error: string; code?: string };

/** background → offscreen: the room work behind a page's `rooms.*` call. Sent
 *  only after the background has checked the page's portal and grant. */
export const OFFSCREEN_ROOMS_PAGE = "offscreen/rooms-page" as const;

export type OffscreenRoomsPageOp =
  /** The host's portal origin and Trust-Task endpoint, from its verified DID document. */
  | { op: "portal"; hostDid: string }
  /** The rooms the member's VTA holds keys for, one entry per (room, member). */
  | { op: "held" }
  /** The identities the member uses at `hostDid`: the principals of their
   *  `didSelfIssued` vault entries naming it — never `hostDid` itself. */
  | { op: "members"; hostDid: string }
  /** The names of `hostDid`'s own rooms, from its record of each of `members`
   *  (`vtc/rooms/memberships/list`, signed as that member): `{ [roomId]: { label, visibility? } }`.
   *  A member whose record could not be read contributes nothing. */
  | { op: "roomNames"; hostDid: string; members: string[] }
  /** The open rooms of `hostDid` each of `members` is in, from its record of
   *  them (`vtc/rooms/memberships/list`): `{ roomId, member, actions }[]`
   *  (`admittedOpenRooms`). The VTA's listing never names an open room — it has
   *  no group — so these stand beside `held`. A member whose record could not
   *  be read contributes nothing. */
  | { op: "openRooms"; hostDid: string; members: string[] }
  /** Each room's own profile, read from `hostDid` as its member by the member's
   *  VTA (`rooms/keys/profile/read`): `{ [roomId]: RoomProfileSummary }`. A room
   *  whose profile could not be read contributes nothing. */
  | { op: "roomProfiles"; hostDid: string; rooms: { roomId: string; member: string }[] }
  // `member`: the persona the request acts as — the share's, never the page's.
  | { op: "info"; hostDid: string; roomId: string; member: string }
  | { op: "browse"; hostDid: string; roomId: string; member: string; prefix?: string; sinceVersion?: number }
  | { op: "read"; hostDid: string; roomId: string; member: string; key: string }
  | { op: "conversation"; hostDid: string; roomId: string; member: string }
  | {
      op: "putNote";
      hostDid: string;
      roomId: string;
      member: string;
      title: string;
      body?: string;
      description?: string;
      tags?: string[];
    }
  | {
      op: "putMessage";
      hostDid: string;
      roomId: string;
      member: string;
      body: string;
      replyTo?: { key: string; version?: number };
    }
  /** The room's `recordMembers`, as its current profile lists them, read as the member. `[]`: none. */
  | { op: "recordMembers"; hostDid: string; roomId: string; member: string }
  | {
      op: "react";
      hostDid: string;
      roomId: string;
      member: string;
      target: { key: string; version?: number };
      value: string;
    }
  /** Withdraw every reaction of the member's with `value` on `target`, as the room reads now. */
  | { op: "unreact"; hostDid: string; roomId: string; member: string; target: string; value: string }
  /** Arm or cancel watches on rooms through the member's VTA (`rooms/keys/watch/0.1`): one request, one host, one member. */
  | {
      op: "watch";
      hostDid: string;
      member: string;
      rooms: { roomId: string; sinceVersion?: number }[];
      leaseSeconds?: number;
      cancel?: true;
    };

export interface OffscreenRoomsPageRequest {
  target: typeof OFFSCREEN_TARGET;
  type: typeof OFFSCREEN_ROOMS_PAGE;
  vtaDid: string;
  restBaseUrl?: string;
  params: OffscreenRoomsPageOp;
}

export type OffscreenRoomsPageResponse = { ok: true; result: unknown } | { ok: false; error: string; code?: string };

/** background → offscreen: the directory work behind a page's call, after the
 *  background checked the page is the community's portal. */
export const OFFSCREEN_DIRECTORY_PAGE = "offscreen/directory-page" as const;

export type OffscreenDirectoryPageOp =
  /** The community's portal origin and Trust-Task endpoint, from its verified DID document. */
  | { op: "portal"; hostDid: string }
  /** The identities the member signs in with at this community. */
  | { op: "members"; hostDid: string }
  /** Read the member's card and schema as them, and build the card to sign. */
  | { op: "prepare"; hostDid: string; member: string }
  /** Have the agent sign `card` as the member and publish it. `card` is the
   *  one `prepare` built, which the person approved. */
  | { op: "publish"; hostDid: string; member: string; card: Record<string, unknown>; revision: number }
  /** The community as the wallet names it (the member's identity's label). */
  | { op: "communityName"; hostDid: string; member: string }
  /** The member's marks on this community's entries, and their lists — from
   *  their own agent. */
  | { op: "marks"; hostDid: string; member: string }
  /** Change the member's marks on one entry. */
  | {
      op: "mark";
      hostDid: string;
      member: string;
      entryId: string;
      starred?: boolean;
      petname?: string;
      removePetname?: true;
      lists?: string[];
    }
  | { op: "putList"; hostDid: string; member: string; listId?: string; name?: string; colour?: string }
  | { op: "deleteList"; hostDid: string; member: string; listId: string }
  /** Read the schema as the member: what the named fields ask of a
   *  credential, and the member's credentials that answer it. */
  | { op: "preparePresent"; hostDid: string; member: string; fields: string[] }
  /** Have the agent present `credentialId` disclosing `claims`, and send it as
   *  the member. Answers `{ undisclosed }`, presenting nothing, when the
   *  credential cannot hide a claim `claims` leaves out. */
  | { op: "present"; hostDid: string; member: string; fields: string[]; credentialId: string; claims: string[] };

/** A credential the member's agent holds that the named fields accept. */
export interface PresentCandidate {
  /** The agent's handle for it. */
  id: string;
  issuerDid?: string;
  types: string[];
  validUntil?: string;
}

/** What `preparePresent` found. */
export interface PreparedPresent {
  communityName: string;
  fields: Array<{ key: string; label: string }>;
  claims: string[];
  candidates: PresentCandidate[];
  /** None held: why, for the person's window only (`directory-page.ts`). */
  notHeld?: string;
}

export interface OffscreenDirectoryPageRequest {
  target: typeof OFFSCREEN_TARGET;
  type: typeof OFFSCREEN_DIRECTORY_PAGE;
  vtaDid: string;
  restBaseUrl?: string;
  params: OffscreenDirectoryPageOp;
}

export type OffscreenDirectoryPageResponse = { ok: true; result: unknown } | { ok: false; error: string; code?: string };

/** background → offscreen: the git work behind a page's call, after the
 *  background checked the page is the community's portal and the person
 *  approved. */
export const OFFSCREEN_GIT_PAGE = "offscreen/git-page" as const;

export type OffscreenGitPageOp =
  /** The community's portal origin and Trust-Task endpoint, from its verified DID document. */
  | { op: "portal"; hostDid: string }
  /** The identities the member signs in with at this community, with its name. */
  | { op: "members"; hostDid: string }
  /** Sign `git-ns/account/link` as the member and send it. */
  | { op: "link"; hostDid: string; member: string; forge: string }
  /** Sign `git-ns/account/unlink` as the member and send it. */
  | { op: "unlink"; hostDid: string; member: string; forge: string; accountId?: string };

export interface OffscreenGitPageRequest {
  target: typeof OFFSCREEN_TARGET;
  type: typeof OFFSCREEN_GIT_PAGE;
  vtaDid: string;
  restBaseUrl?: string;
  params: OffscreenGitPageOp;
}

export type OffscreenGitPageResponse = { ok: true; result: unknown } | { ok: false; error: string; code?: string };

/** background → offscreen: the payments work behind a page's call. The
 *  approver's statement is signed by `OFFSCREEN_STEP_UP_APPROVER`'s
 *  `sign-enrol`, between `start` and `finish`. */
export const OFFSCREEN_PAYMENTS_PAGE = "offscreen/payments-page" as const;

export type OffscreenPaymentsPageOp =
  /** The community's portal origin and Trust-Task endpoint, from its verified DID document. */
  | { op: "portal"; hostDid: string }
  /** The identities the member signs in with at this community, with its name. */
  | { op: "members"; hostDid: string }
  /** Sign `approvers/enrol/start` as the member and send it. */
  | { op: "start"; hostDid: string; member: string }
  /** Sign `approvers/enrol/finish` as the member, carrying the device's statement, and send it. */
  | {
      op: "finish";
      hostDid: string;
      member: string;
      enrollmentId: string;
      approverDid: string;
      statement: Record<string, unknown>;
      label?: string;
    };

export interface OffscreenPaymentsPageRequest {
  target: typeof OFFSCREEN_TARGET;
  type: typeof OFFSCREEN_PAYMENTS_PAGE;
  vtaDid: string;
  restBaseUrl?: string;
  params: OffscreenPaymentsPageOp;
}

export type OffscreenPaymentsPageResponse = { ok: true; result: unknown } | { ok: false; error: string; code?: string };

/** background → offscreen: the elections work behind a page's call, after the
 *  background checked the page is the community's portal (and, for a ticket or
 *  a vote, the person approved in the wallet's window). */
export const OFFSCREEN_ELECTIONS_PAGE = "offscreen/elections-page" as const;

export type OffscreenElectionsPageOp =
  /** The community's portal origin and Trust-Task endpoint, from its verified DID document. */
  | { op: "portal"; hostDid: string }
  /** The identities the member signs in with at this community, with its name. */
  | { op: "members"; hostDid: string }
  /** The ballot box's cast door, `<TrustTaskHTTPS>/trust-tasks`, from its DID document. */
  | { op: "ballotBox"; ballotBox: string }
  /** `vtc/elections/list`, signed by the member's VTA as the member. */
  | { op: "list"; hostDid: string; member: string }
  /** `vtc/elections/show`, the same way — the whole answer, for the background.
   *  `readAs`: the read presents the member's membership credential issued by
   *  exactly `memberOf`, which the member chose to show (VTI-VOT-015, 016). */
  | { op: "show"; hostDid: string; member: string; electionId: string; readAs?: ElectionReadAs }
  /** Whether the member holds a membership credential issued by exactly
   *  `memberOf`, about `member` — answered before they are asked to present it. */
  | { op: "membership"; hostDid: string; member: string; memberOf: string }
  /** Take the member's ticket: register → the community issues it blind → accept.
   *  `presentFor`: under a credential roll, the `roll.memberOf` the member chose
   *  to present their membership of in the claim (VTI-VOT-025); the work refuses
   *  a credential roll naming any other. */
  | { op: "takeTicket"; hostDid: string; member: string; electionId: string; readAs?: ElectionReadAs; presentFor?: string }
  /** A cast, in the three steps the ballot window shows (`elections-page.ts`).
   *  First: read the election afresh, check the ballot against it, and have the
   *  VTA build and sign the cast under a key made for it alone. */
  | { op: "castPrepare"; hostDid: string; member: string; electionId: string; ballot: unknown; readAs?: ElectionReadAs }
  /** Then: wait `delayMs` (at most `MAX_CAST_DELAY_MS`), and post the cast to
   *  the ballot box exactly as the VTA built it. Answers the ballot box's receipt. */
  | { op: "castPost"; castDocument: Record<string, unknown>; ballotBox: string; endpoint: string; delayMs: number }
  /** Last: the VTA keeps and checks the receipt (`vta/pcs/voter/receipt`). */
  | { op: "castKeep"; hostDid: string; member: string; electionId: string; receipt: Record<string, unknown> }
  /** After close (VTI-VOT-053): how many receipts the member's VTA keeps for
   *  the election, and the ballot box they are from (`voter/receipts/list`). */
  | { op: "receiptsKept"; hostDid: string; member: string; electionId: string }
  /** Then: the head the community kept at close — from `show`, or from the
   *  tombstone once the election's board is deleted — each receipt's inclusion
   *  proof from the ballot box at `endpoint`, and the VTA's check of each. */
  | { op: "receiptsCheck"; hostDid: string; member: string; electionId: string; endpoint: string; readAs?: ElectionReadAs }
  /** The notifications of the kind `election` the member's VTA holds for this
   *  community's elections, in the context of the identity `member` lives in
   *  (`vta/notifications/list`, VTI-NTF-063). */
  | { op: "notified"; hostDid: string; member: string }
  /** An election notification the VTA holds, opened from the wallet's own
   *  view: read afresh from the VTA, with the community's Trust-Task endpoint. */
  | { op: "notifiedTarget"; contextId: string; recordId: string }
  /** Read the notified election from its community as the DID the
   *  notification was addressed to. `present`: present that member's
   *  membership credential issued by exactly the notification's audience,
   *  which the member chose to show (VTI-VOT-016). */
  | { op: "notifiedShow"; contextId: string; recordId: string; present?: boolean }
  /** Whether that member holds a membership credential issued by exactly the
   *  notification's audience — answered before they are asked to present it. */
  | { op: "notifiedMembership"; contextId: string; recordId: string };

export interface OffscreenElectionsPageRequest {
  target: typeof OFFSCREEN_TARGET;
  type: typeof OFFSCREEN_ELECTIONS_PAGE;
  vtaDid: string;
  restBaseUrl?: string;
  params: OffscreenElectionsPageOp;
}

/** A read that presents the member's membership credential for `memberOf`. */
export interface ElectionReadAs {
  memberOf: string;
}

/** `code`: the community's or the VTA's refusal code (its local name), where
 *  the work was refused by one — what the background switches on (R3.7). */
export type OffscreenElectionsPageResponse = { ok: true; result: unknown } | { ok: false; error: string; code?: string };

/**
 * Port name for one room write from the console — a file transfer, a note, or a
 * curation — console → offscreen. The port's lifetime is the operation's:
 * closing it stops it, and an upload stopped part way releases what the host
 * reserved for it. Records go to the host from the offscreen document, never
 * from the console, whose bridge reaches only the wallet's own agent.
 */
export const ROOM_FILES_PORT = "vta-wallet/room-files" as const;

interface RoomFilesTarget {
  vtaDid: string;
  restBaseUrl?: string;
  roomId: string;
  hostDid: string;
  /** The member (persona DID) to act as. Required where the VTA holds more
   *  than one member of the room: it refuses rather than choose. */
  member?: string;
  /**
   * The member's own name record as the console read it (rule 2 of
   * `MemberProfileRecord`, rooms/_shared/0.3): after a write whose version runs
   * more than 500 past it, the offscreen document writes the name again
   * (*Near the room's head*, trust-tasks-tf #1038). Absent where the console
   * holds none, or the name is withdrawn.
   */
  ownName?: { key: string; version: number; name: string; writtenAt?: string; editedAt?: string };
}

/** console → offscreen, once, as the port's first message. */
export type RoomFilesOpen =
  | (RoomFilesTarget & {
      kind: "put";
      name: string;
      mediaType?: string;
      /** The number of bytes the `data` messages will carry, in all. */
      size: number;
      title?: string;
      description?: string;
      tags?: string[];
      padme?: boolean;
    })
  | (RoomFilesTarget & { kind: "get"; key: string })
  /**
   * Write a note, or replace one. With no `key` it is a new record under a
   * fresh opaque key; with one, `replaces` is the version the member read, and
   * the host refuses the write if anything has replaced it since.
   */
  | (RoomFilesTarget & { kind: "note"; key?: string; replaces?: number; title: string; body?: string })
  /**
   * Write the member's own name in the room (`memberProfile`, rooms/_shared/0.3),
   * empty to withdraw it. `held`: the name records the console read, by author —
   * the member's own, if among them, is written over rather than doubled. The
   * offscreen document reads the room's profile and refuses unless it lists
   * `kind` and `memberProfile`.
   */
  | (RoomFilesTarget & { kind: "name"; name: string; held?: { author: string; key: string; version: number }[] })
  /** Change a record's standing: retract, demote, restore, pin. */
  | (RoomFilesTarget & {
      kind: "curate";
      key: string;
      status?: "active" | "deprecated" | "retracted";
      pinned?: boolean;
      reason?: string;
      expectedVersion?: number;
    });

/** console → offscreen, after a `put` open: the file, in order, then `end`. */
export type RoomFilesUpload = { kind: "data"; data: string /* base64url */ } | { kind: "end" };

/** offscreen → console. */
export type RoomFilesMessage =
  | { kind: "progress"; stage: string; done?: number; total?: number }
  /** Plaintext that has opened but is not yet the file its author signed. Held,
   *  never released, until `got`; discarded on `failed`. */
  | { kind: "provisional"; data: string /* base64url */ }
  /** `author`: the member the record was written as — the persona, never the wallet. */
  | { kind: "put"; key: string; version: number; blobRef: string; size: number; author: string }
  | {
      kind: "got";
      /** The author's manifest. Untrusted text from another member. */
      file: { name: string; mediaType?: string; size: number };
      author: string;
      /** Whether `author` signed the record; false on an open room, where it is the host's word. */
      signed: boolean;
      version: number;
      title?: string;
      description?: string;
      tags?: string[];
    }
  /** A note written or replaced, as the member. */
  | { kind: "noted"; key: string; version: number; author: string }
  /** The member's name written (or withdrawn), as the member. */
  | { kind: "named"; key: string; version: number; author: string }
  /** A record's new standing, as the host recorded it. */
  | { kind: "curated"; key: string; version: number; status: "active" | "deprecated" | "retracted"; pinned?: boolean }
  | { kind: "failed"; error: string; code?: string };

// ── A community's offers of its rooms ───────────────────────────────────────
//
// `vtc/rooms/offers/{list,accept}/0.1`, as the member, from the wallet: the
// console's Data rooms page lists the offers of every community the member
// signs in to, and accepts one after the member confirms it in the wallet's own
// window. The work runs in the offscreen document (`room-offers-offscreen.ts`);
// the background decides who may ask and raises the confirm window
// (`room-offers-background.ts`). See `room-offers-policy.ts`.

/** console → background: list offers, or accept one. Extension pages only. */
export const RUNTIME_ROOM_OFFERS = "vta-wallet/room-offers" as const;

/**
 * console → background: the live "while this room is open" grants
 * (`room-session-grant.ts`), or Stop one. Extension pages only: they live in the
 * worker's memory, never in storage.
 */
export const RUNTIME_ROOM_SESSION_GRANTS = "vta-wallet/room-session-grants" as const;

export type RoomSessionGrantsOp = { op: "list" } | { op: "stop"; id: string };

export interface RuntimeRoomSessionGrantsRequest {
  type: typeof RUNTIME_ROOM_SESSION_GRANTS;
  params: RoomSessionGrantsOp;
}

export type RuntimeRoomSessionGrantsResponse =
  | { ok: true; result: import("./room-session-grant.js").SessionGrantRow[] }
  | { ok: false; error: string };

export type RoomOffersConsoleOp =
  /** Every community the member signs in to, and its offers to each identity used there. `force` reads afresh. */
  | { op: "overview"; force?: boolean }
  /** Accept one offer, after the member confirms it in the wallet's window. */
  | { op: "accept"; communityDid: string; member: string; roomId: string };

export interface RuntimeRoomOffersRequest {
  type: typeof RUNTIME_ROOM_OFFERS;
  params: RoomOffersConsoleOp;
}

export type RuntimeRoomOffersResponse = { ok: true; result: unknown } | { ok: false; error: string; code?: string };

/** One community in the console's overview. */
export interface OffersCommunityView {
  communityDid: string;
  /** The community's Trust-Task origin, from its DID document. */
  endpointOrigin?: string;
  /** False until the member lets the wallet reach `endpointOrigin` (asked in a click). */
  reachable: boolean;
  /** Why the community's endpoint could not be found. */
  error?: string;
  members: { member: string; offers: import("./room-offers-policy.js").OfferView[]; error?: string; code?: string }[];
}

export interface OffersOverview {
  vtaDid: string;
  communities: OffersCommunityView[];
  /**
   * Parties the member signs in to that make no room offers — no
   * `TrustTaskHTTPS` service, or `vtc/rooms/memberships/list` not served (code
   * `noRoomOffers`). Left out of `communities`: nothing there to act on.
   */
  noOffers: string[];
  /** Offers that wait for the member: what the badge shows. */
  openCount: number;
  readAt: string;
}

/** What an accept reports back. */
export interface OfferAcceptedView {
  communityDid: string;
  member: string;
  roomId: string;
  visibility: string;
  joined: boolean;
  epoch?: number;
  resumed: boolean;
}

/** background → offscreen: the offer work. */
export const OFFSCREEN_ROOM_OFFERS = "offscreen/room-offers" as const;

export type OffscreenRoomOffersOp =
  /** Every (community, member) the wallet's sign-in entries name. */
  | { op: "sources" }
  /** The community's Trust-Task dispatcher URL, from its DID document. */
  | { op: "endpoint"; communityDid: string }
  /** The community's offers to `member`, as views (no credential). */
  | { op: "list"; communityDid: string; member: string }
  /** Accept one; the member has confirmed it. */
  | { op: "accept"; communityDid: string; member: string; roomId: string };

export interface OffscreenRoomOffersRequest {
  target: typeof OFFSCREEN_TARGET;
  type: typeof OFFSCREEN_ROOM_OFFERS;
  vtaDid: string;
  restBaseUrl?: string;
  params: OffscreenRoomOffersOp;
}

export type OffscreenRoomOffersResponse = { ok: true; result: unknown } | { ok: false; error: string; code?: string };

// ─── A step-up handed to the person by a trigger link (VTI-LNK-125 – 131) ───
//
//   popup / content script ──RUNTIME_PASTED_LINK / RUNTIME_TRIGGER_LINK──▶ background
//       The person pasted a `step-up` link into the popup, or clicked one on a
//       page. The background re-parses it and runs the flow; nothing is
//       answered to a page. (The popup's box also takes a `sign-in` link,
//       which opens the sign-in window with no page origin: see
//       `sign-in-flows.ts`.)
//
//   background ──OFFSCREEN_STEP_UP_FLOW──▶ offscreen
//       `read`: the offscreen document reads the step-up from the community,
//       signed as the person's identity there, and checks it
//       (`step-up-flows.ts`). Where the wallet holds more than one identity at
//       the community it sends nothing and answers `choose`; the background
//       asks the person which (`kind=step-up-identity`), then reads again
//       with that `entryId` (VTI-LNK-129). The background then raises the
//       approver prompt with what was read, and on approval has the approver
//       sign (`OFFSCREEN_STEP_UP_APPROVER`, `sign-step-up`). `answer`: the
//       approve-response the person's agent signs as the subject, sent to the
//       community. `end`: the person declined; forget the flow.

/** popup → background: a trigger link the person pasted — a `step-up` link,
 *  or a `sign-in` link an assistant opened for its own key (`vtc-mcp`'s
 *  `vtc_sign_in`). Extension pages only: pasting is the person's own act
 *  (VTI-LNK-056), and a page has no business claiming it. */
export const RUNTIME_PASTED_LINK = "vta-wallet/pasted-link" as const;

export interface RuntimePastedLinkRequest {
  type: typeof RUNTIME_PASTED_LINK;
  link: string;
}

/** What the person is told: opened (the popup's answer: the flow runs on and
 *  its outcome is a notice), approved, declined, or why not, in the words
 *  VTI-LNK-021 gives each outcome. */
export type RuntimeStepUpLinkResponse =
  | { ok: true; result: { outcome: "opened" | "approved" | "declined" } }
  | { ok: false; error: string };

export const OFFSCREEN_STEP_UP_FLOW = "offscreen/step-up-flow" as const;

/** `chrome.storage.session` key prefix for the identity chooser a `step-up`
 *  link raises when the wallet holds more than one identity at the community
 *  (VTI-LNK-129): the record is a {@link StepUpIdentityChoiceView}. */
export const STEP_UP_IDENTITY_CHOICE_PREFIX = "step-up-identity-choice:" as const;

/** What the identity chooser shows: the community, and the wallet's own
 *  records of its identities there. The chosen `entryId` comes back as the
 *  consent result's `selectedDid` slot, and is held to this list. */
export interface StepUpIdentityChoiceView {
  vtcDid: string;
  identities: Array<{ entryId: string; label: string }>;
}

export type OffscreenStepUpFlowOp =
  | { op: "read"; link: string; vtaDid: string; restBaseUrl?: string; entryId?: string }
  | { op: "answer"; flowId: string; statement: Record<string, unknown> }
  | { op: "end"; flowId: string };

export type OffscreenStepUpFlowRequest = {
  target: typeof OFFSCREEN_TARGET;
  type: typeof OFFSCREEN_STEP_UP_FLOW;
} & OffscreenStepUpFlowOp;

export type OffscreenStepUpFlowResponse = { ok: true; result: unknown } | { ok: false; error: string };
