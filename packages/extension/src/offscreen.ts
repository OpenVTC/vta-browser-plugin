/// <reference types="chrome" />

// Offscreen document — runs the DIDComm login on behalf of the service
// worker. A real (hidden) document context, so dynamic `import()`, a DOM,
// WASM, and WebSocket all work here, unlike an MV3 service worker. The
// did:webvh resolver (didwebvh-ts) and the mediator session need exactly
// those, which is why this lives here rather than in `background.ts`.

import {
  connectMediatorSession,
  createStopwatch,
  DidcommVtaTransport,
  didcommKeyAgreementFromSigning,
  generateSigningIdentity,
  Identity,
  IndexedDBKVStore,
  loginViaTrustTask,
  rpHttpsSender,
  type TaskSigner,
  claimInboundDocument,
  type MediatorConnection,
  MediatorSessionBridge,
  performRpStepUp,
  resolveKeyAgreement,
  parseTaskConsentRequest,
  putPendingInbound,
  listPendingInbound,
  removePendingInbound,
  ReconnectScheduler,
  parseTaskConsentGranted,
  requestTask,
  buildTaskConsentDecision,
  parseTaskConsentOutcome,
  taskConsentOutcomeThread,
  loadApproverIdentity,
  approverDid,
  TRUST_TASK_ENVELOPE_TYPE,
  ApproverPrfSecretWrap,
  type ApproverIdentityResult,
  type ParsedTaskConsentRequest,
  resolveMediatorEndpoint,
  resolveVtaServices,
  agentRelayMediator,
  withFetchTimeout,
  type VtaServices,
  resolveVtaTspEndpoint,
  resolveVtaTspEndpointCached,
  unpackInboundTsp,
  isInboundTspControl,
  applyInboundControl,
  RestChannel,
  TspChannel,
  MediatorSessionTspTransport,
  MemoryRelationshipStore,
  probeRoundTrip,
  tspHolderIdentityFromSecret,
  setDeviceWake,
  type AdminScope,
  type SigningIdentity,
  signingIdentityFromSecret,
  signTrustTask,
  deriveSigningKeyId,
  forgetHolderRecord,
  holderIdentityState,
  holderInputsFromAdminReply,
  installVtaMintedHolder,
  provisionRefusalOf,
  runProvisionIntegration,
  type TrustTaskChannel,
  vaultDelete,
  vaultGet,
  vaultList,
  vaultProxyLogin,
  vaultRelease,
  vaultUpsert,
  contextsCreate,
  contextsList,
  didsList,
  VtaSession,
  verifyDid,
  buildTrustTask,
  verifyTrustTaskReply,
  checkDecisionApproval,
  checkStepUpApproval,
  ensureStepUpApprover,
  proofPurposeForDocumentType,
  signDecisionApproval,
  signEnrolAttestation,
  signStepUpApproval,
  stepUpApproverDid,
  setRemoteDidResolver,
  setLocalDidGuard,
  guardDidHost,
  vtaDidResolver,
} from "@openvtc/pnm-core";
import {
  verifyDisclosureStepUp,
  disclosureApprovalPayload,
} from "@openvtc/pnm-core/persona";
import { webvhDidCreate, webvhServerList } from "@openvtc/pnm-core/webvh";
import { parseRoomsKeysChanged } from "@openvtc/pnm-core/rooms";
import { base64url, netGuard } from "@openvtc/vti-didcomm-js";
import { grantCommand } from "./grant-command.js";
import { forgetInbox, getSettings, inboxFor, inboxToAdopt, setInbox } from "./config.js";
import { isDevBuild, walletNetPolicy } from "./net-policy.js";
import { isReusable, isSuperseded, retireConnection, startWakeWatch } from "./warm-session-health.js";
import { loadHolder } from "./holder.js";
import { rpStepUpExecutorDids } from "./page-task-policy.js";
import { offscreenTaskRefusal } from "./offscreen-task-policy.js";
import { WebAuthnPrfSecretWrap } from "./webauthn-prf-wrap.js";
import type { Transport, TransportHealth, TransportObservation } from "./transports.js";
import {
  TRANSPORT_DIAGNOSIS,
  classifyTransportFailure,
  originOf,
  probeReachable,
  type Reachability,
} from "./transport-diagnosis.js";
import {
  MediatorFallback,
  agentLabel,
  fallbackNotification,
  noReplyDetail,
  withExpiredFallbackDropped,
} from "./mediator-fallback.js";
import {
  OFFSCREEN_DIDCOMM_LOGIN,
  OFFSCREEN_GET_STATUS,
  OFFSCREEN_TRANSPORT_HEALTH,
  type TransportHealthResult,
  OFFSCREEN_RUN_DIAGNOSTICS,
  type OffscreenRunDiagnosticsRequest,
  type DiagnosticCheck,
  type DiagnosticsReport,
  OFFSCREEN_LOCK_WALLET,
  OFFSCREEN_CREATE_CONTEXT,
  OFFSCREEN_DERIVE_SIGNING_KEY_ID,
  OFFSCREEN_HOLDER_STATE,
  OFFSCREEN_LIST_CONTEXTS,
  OFFSCREEN_LIST_DIDS,
  OFFSCREEN_UNLOCK_PRF,
  OFFSCREEN_APPROVER_STATE,
  OFFSCREEN_UNLOCK_APPROVER,
  type OffscreenUnlockApproverRequest,
  OFFSCREEN_FORGET_HOLDER_RECORD,
  OFFSCREEN_REFRESH_VTA_TRANSPORTS,
  OFFSCREEN_REST_LOGIN,
  OFFSCREEN_SET_WAKE,
  OFFSCREEN_WALLET_LOCK_STATE,
  INBOX_NOT_CONFIGURED,
  MEDIATOR_REQUIRED,
  type OnboardStage,
  RUNTIME_ONBOARD_PROGRESS,
  OFFSCREEN_ONBOARD_CONNECT,
  OFFSCREEN_ONBOARD_CONTEXTS,
  OFFSCREEN_ONBOARD_PREPARE,
  OFFSCREEN_SIGN_TRUST_TASK,
  OFFSCREEN_STEP_UP_APPROVER,
  type OffscreenStepUpApproverRequest,
  OFFSCREEN_START_INBOUND,
  OFFSCREEN_SET_DID_RESOLVER,
  OFFSCREEN_APPROVE_SESSION_STEP_UP,
  OFFSCREEN_DISCLOSURE_STEP_UP,
  RUNTIME_DISCLOSURE_STEP_UP_CONSENT,
  type OffscreenDisclosureStepUpRequest,
  type RuntimeDisclosureStepUpConsentRequest,
  type RuntimeDisclosureStepUpConsentResponse,
  OFFSCREEN_TARGET,
  OFFSCREEN_VAULT_DELETE,
  OFFSCREEN_REQUEST_TASK,
  OFFSCREEN_VAULT_LIST,
  OFFSCREEN_VAULT_PROXY_LOGIN,
  OFFSCREEN_VAULT_RELEASE,
  OFFSCREEN_VAULT_UPSERT,
  OFFSCREEN_VERIFY_DID,
  RUNTIME_TASK_CONSENT,
  CONSENT_KEEPALIVE_PORT,
  RUNTIME_STEP_UP_CONSENT,
  RUNTIME_EMIT_WALLET_EVENT,
  RUNTIME_ROOMS_KEYS_CHANGED,
  type RuntimeRoomsKeysChanged,
  RUNTIME_NOTIFY,
  type RuntimeNotifyRequest,
  type OffscreenDidcommLoginRequest,
  type OffscreenRestLoginRequest,
  type OffscreenCreateContextRequest,
  type OffscreenDeriveSigningKeyIdRequest,
  type OffscreenOnboardConnectRequest,
  type OffscreenOnboardPrepareRequest,
  type OffscreenUnlockPrfRequest,
  type OffscreenSetWakeRequest,
  type OffscreenSignTrustTaskRequest,
  type OffscreenApproveSessionStepUpRequest,
  type RuntimeApproveSessionStepUpResponse,
  type RuntimeStepUpConsentRequest,
  type RuntimeStepUpConsentResponse,
  type OffscreenVaultDeleteRequest,
  type OffscreenRequestTaskRequest,
  type OffscreenVaultListRequest,
  type OffscreenVaultProxyLoginRequest,
  type OffscreenVaultReleaseRequest,
  type OffscreenVaultUpsertRequest,
  type OffscreenVerifyDidRequest,
  type OffscreenStartInboundRequest,
  type OffscreenSetDidResolverRequest,
  type DidResolverVta,
  type OnboardConnectResult,
  type OnboardPrepareResult,
  type RuntimeLoginResponse,
  type SignTrustTaskParams,
  type SignTrustTaskResult,
  type VerifyRpDidResult,
} from "./bridge-protocol.js";
import {
  MEDIATOR_MONITOR_PORT,
  OFFSCREEN_MEDIATOR,
  type KnownRelay,
  type MediatorOp,
  type MediatorOpResult,
  type MonitorMessage,
  type MonitorOpen,
  type OffscreenMediatorRequest,
  type RuntimeMediatorResponse,
} from "./bridge-protocol.js";
import {
  OFFSCREEN_ROOM_HOST_ENDPOINT,
  type OffscreenRoomHostEndpointRequest,
  type OffscreenRoomHostEndpointResponse,
} from "./bridge-protocol.js";
import { installRoomFilesPort, isNoTrustTaskService, resolveRoomHostEndpoint } from "./room-files-offscreen.js";
import { runRoomsPageOp } from "./room-page-offscreen.js";
import { runDirectoryPageOp } from "./directory-page-offscreen.js";
import { runNotificationsPageOp } from "./notifications-page-offscreen.js";
import { runGitPageOp } from "./git-page-offscreen.js";
import { runPaymentsPageOp } from "./payments-page-offscreen.js";
import { runElectionsPageOp } from "./elections-page-offscreen.js";
import { pageFailure } from "./page-error.js";
import { OfferOpError, runRoomOffersOp } from "./room-offers-offscreen.js";
import {
  OFFSCREEN_ROOM_OFFERS,
  type OffscreenRoomOffersRequest,
  type OffscreenRoomOffersResponse,
} from "./bridge-protocol.js";
import {
  OFFSCREEN_ROOMS_PAGE,
  type OffscreenRoomsPageRequest,
  type OffscreenRoomsPageResponse,
  OFFSCREEN_DIRECTORY_PAGE,
  type OffscreenDirectoryPageRequest,
  type OffscreenDirectoryPageResponse,
  OFFSCREEN_NOTIFICATIONS_PAGE,
  type OffscreenNotificationsPageRequest,
  type OffscreenNotificationsPageResponse,
  OFFSCREEN_GIT_PAGE,
  OFFSCREEN_PAYMENTS_PAGE,
  type OffscreenPaymentsPageRequest,
  type OffscreenPaymentsPageResponse,
  OFFSCREEN_ELECTIONS_PAGE,
  type OffscreenElectionsPageRequest,
  type OffscreenElectionsPageResponse,
  type OffscreenGitPageRequest,
  type OffscreenGitPageResponse,
} from "./bridge-protocol.js";
import {
  OFFSCREEN_SIGN_IN_STEP,
  OFFSCREEN_KEY_AUTHORIZATION_STEP,
  OFFSCREEN_APPROVAL_UV_STEP,
  RUNTIME_APPROVAL_UV_OPEN,
  type OffscreenApprovalUvStepRequest,
  type OffscreenApprovalUvStepResponse,
  type RuntimeApprovalUvOpenRequest,
  type RuntimeApprovalUvOpenResponse,
  type OffscreenKeyAuthorizationStepRequest,
  type OffscreenKeyAuthorizationStepResponse,
  OFFSCREEN_STEP_UP_FLOW,
  type OffscreenStepUpFlowRequest,
  type OffscreenStepUpFlowResponse,
  OFFSCREEN_SIGN_IN_PAGE_NUMBER,
  OFFSCREEN_UV_SETTINGS,
  type OffscreenSignInPageNumberRequest,
  type OffscreenSignInStepRequest,
  type OffscreenUvSettingsRequest,
  type RuntimeSignInStepResponse,
  type RuntimeUvSettingsResponse,
  type UvSettingsAgent,
} from "./bridge-protocol.js";
import { SignInFlows, type SignInUv, type SignInVaultEntry } from "./sign-in-flows.js";
import { OOB_OPERATIONAL_TYPES } from "@openvtc/pnm-core/vtc";
import { KeyAuthorizationFlows } from "./key-authorization-flows.js";
import { ApprovalUvFlows, approvalWhat } from "./approval-uv-flows.js";
import { StepUpFlows } from "./step-up-flows.js";
import {
  approvers as uvApproversAt,
  enrolPhone,
  enrolPin,
  startRemoteChange,
  pollRemoteChange,
  cancelRemoteChange,
  type RemoteChangeStep,
  enrolWithApproval,
  UvKeyChangeUnavailableError,
  pinConsent,
  pinUserVerification,
  recordPrfEnrolment,
  uvEnrolledKey,
  uvEnrolmentOrRecovered,
  type SignInUvDeps,
  type UvEnrolledRecord,
} from "./sign-in-uv.js";
import { bindProfile, profileLabelFor } from "./first-use-profile.js";
import {
  buildUserVerificationDecision,
  vaultSignRefusal,
  UV_REFUSAL_INVALID,
  signWithUserVerificationRequest,
  vaultSignWithUserVerification,
  buildUvConsentDecision,
  collectPages,
  ensureDeviceRegistered,
  prfSealedUvKeyEnrolment,
  signInUvKey,
  signInUvKeyDid,
  forgetSignInUvKey,
  isSignInUvKeyUnopenable,
  deviceUvRefusal,
  DEVICE_UV_KEY_CHANGE_PROOF_INVALID,
  base64urlToBytes,
  vaultOobRefusal,
  vaultSignIdentify,
  vaultSignGrant,
  vaultSignKeyAuthorization,
  vaultSignApproval,
  vaultSigningDoor,
  OOB_NOT_ENROLLED_DEVICE,
  OOB_NO_UV_KEY,
  type TrustTaskEnvelope,
  type UvConsent,
} from "@openvtc/pnm-core";
import { describeThisDevice } from "./device-name.js";
import { relayFailure } from "./relay-failure.js";
import { requestFailureLog } from "./request-failure-log.js";
import { roundTripCheck, type ProbeOutcome } from "./round-trip-check.js";
import { chooseTrustTaskSigner, needsVault, SignAsUnavailableError } from "./sign-identity.js";
import { didcommLoginRefusal, didcommLoginResult } from "./didcomm-login.js";
import { isLensTask, knownRelays, mayOperateMediator } from "./mediator-standing.js";
import {
  MonitorSequencer,
  monitorBatchOf,
  monitorSubscribe,
  monitorUnsubscribe,
  type MediatorCaller,
  type MonitorFilter,
} from "@openvtc/pnm-core/mediator";

// Request durable IndexedDB on offscreen-document load. The wallet's
// irreplaceable key material (the v4 holder records) lives in
// IndexedDB here, while the non-secret `connection` metadata lives in
// `chrome.storage.local` (popup zustand store). Those two stores have
// different eviction semantics: `chrome.storage.local` is not cleared
// by the browser's "Cookies and other site data" wipe or by storage
// pressure, but best-effort IndexedDB IS. That asymmetry is what
// produces the "Stale connection cleared — no holder identity is
// persisted" state — the connection survives while the holder keys are
// silently evicted, leaving no recovery path but re-onboarding.
//
// `navigator.storage.persist()` marks this origin's storage durable so
// the browser stops evicting it under pressure. It's idempotent and
// cheap, but we gate on `persisted()` first so a granted box doesn't
// re-request on every offscreen spin-up. Never let this throw — a
// failed/absent StorageManager must not break offscreen startup; the
// wallet still works, it's just back to best-effort durability.
void (async function ensurePersistentStorage(): Promise<void> {
  try {
    if (!navigator.storage?.persist) {
      console.warn("[pnm] StorageManager.persist unavailable — IndexedDB remains best-effort");
      return;
    }
    if (await navigator.storage.persisted()) return; // already durable
    const granted = await navigator.storage.persist();
    console.info(
      granted
        ? "[pnm] persistent storage granted — IndexedDB holder records are now eviction-protected"
        : "[pnm] persistent storage request denied — IndexedDB holder records remain best-effort",
    );
  } catch (e: unknown) {
    console.warn("[pnm] persistent storage request failed:", e instanceof Error ? e.message : e);
  }
})();

chrome.runtime.onMessage.addListener((message, sender, respond) => {
  // Every failed reply is logged on its way out, whichever handler built it.
  // One wrapper rather than 33 catch sites, so a handler added later cannot
  // forget. See `request-failure-log.ts`.
  const startedAt = performance.now();
  const sendResponse = (response?: unknown): void => {
    const line = requestFailureLog(message, response, performance.now() - startedAt);
    if (line) console.warn(...line);
    respond(response);
  };
  // Defence-in-depth sender check — same rationale as the
  // background listener (M4 from the May 2026 security review).
  // MV3 isolation enforces this at the manifest layer; this
  // re-check surfaces a useful warn if anything ever slips
  // past.
  if (sender.id !== chrome.runtime.id) {
    // eslint-disable-next-line no-console
    console.warn(
      `[offscreen] rejecting message from foreign sender id=${sender.id} url=${sender.url}`,
    );
    sendResponse({ ok: false, error: "foreign sender rejected" });
    return false;
  }

  const msg = message as { target?: string; type?: string };
  if (msg?.target !== OFFSCREEN_TARGET) return false; // not for us
  // Deny by default: every op here holds or uses key material, and none is
  // a page's to drive. `sender.id` admits content scripts (each carries this
  // extension's id), so the only senders accepted are the extension's own
  // pages and its service worker. Page traffic reaches this document only
  // through the background, after the background's gates.
  if (!isExtensionContextSender(sender)) {
    // eslint-disable-next-line no-console
    console.warn(`[offscreen] refusing ${msg.type} from a page context ${sender.url}`);
    sendResponse({ ok: false, error: "offscreen operations come from the wallet itself" });
    return false;
  }
  if (msg.type === OFFSCREEN_DIDCOMM_LOGIN) {
    doDidcommLogin(message as OffscreenDidcommLoginRequest)
      .then(sendResponse)
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true; // async sendResponse
  }
  if (msg.type === OFFSCREEN_STEP_UP_FLOW) {
    // Only the background drives a step-up flow; a content script reaching
    // this listener directly is refused.
    if (!isExtensionContextSender(sender)) {
      sendResponse({ ok: false, error: "step-up flows are the wallet's own" } satisfies OffscreenStepUpFlowResponse);
      return false;
    }
    doStepUpFlow(message as OffscreenStepUpFlowRequest)
      .then(sendResponse)
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true; // async sendResponse
  }
  if (msg.type === OFFSCREEN_SIGN_IN_PAGE_NUMBER) {
    const req = message as OffscreenSignInPageNumberRequest;
    signInFlows.pageNumber(req.flowId, req.matchNumber);
    return false;
  }
  if (msg.type === OFFSCREEN_APPROVAL_UV_STEP) {
    // As a sign-in step: a PIN may be in one, and only the background relays.
    if (!isExtensionContextSender(sender)) {
      sendResponse({
        ok: false,
        error: "approval steps come from the wallet's own window",
      } satisfies OffscreenApprovalUvStepResponse);
      return false;
    }
    const { target: _t, type: _ty, ...step } = message as OffscreenApprovalUvStepRequest;
    approvalUvFlows
      .step(step)
      .then((result): OffscreenApprovalUvStepResponse => ({ ok: true, result }))
      .then(sendResponse)
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true; // async sendResponse
  }
  if (msg.type === OFFSCREEN_KEY_AUTHORIZATION_STEP) {
    // As a sign-in step: a PIN may be in one, and only the background relays.
    if (!isExtensionContextSender(sender)) {
      sendResponse({
        ok: false,
        error: "key authorization steps come from the wallet's own window",
      } satisfies OffscreenKeyAuthorizationStepResponse);
      return false;
    }
    const req = message as OffscreenKeyAuthorizationStepRequest;
    keyAuthorizationFlows
      .step(req)
      .then(
        ({ result, signedEnvelope }): OffscreenKeyAuthorizationStepResponse => ({
          ok: true,
          result,
          ...(signedEnvelope ? { signedEnvelope } : {}),
        }),
      )
      .then(sendResponse)
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true; // async sendResponse
  }
  if (msg.type === OFFSCREEN_SIGN_IN_STEP) {
    // The background relays the sign-in window's steps; a PIN may be in one.
    // A content script reaching this listener directly is refused.
    if (!isExtensionContextSender(sender)) {
      sendResponse({ ok: false, error: "sign-in steps come from the wallet's own window" } satisfies RuntimeSignInStepResponse);
      return false;
    }
    const req = message as OffscreenSignInStepRequest;
    signInFlows
      .step(req)
      .then((result): RuntimeSignInStepResponse => ({ ok: true, result }))
      .then(sendResponse)
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true; // async sendResponse
  }
  if (msg.type === OFFSCREEN_UV_SETTINGS) {
    // The options page, through the background. A PIN may be in it.
    if (!isExtensionContextSender(sender)) {
      sendResponse({ ok: false, error: "sign-in approval settings are the wallet's own" } satisfies RuntimeUvSettingsResponse);
      return false;
    }
    doUvSettings(message as OffscreenUvSettingsRequest)
      .then(sendResponse)
      .catch((e: unknown) => sendResponse(uvSettingsFailure(e)));
    return true; // async sendResponse
  }
  if (msg.type === OFFSCREEN_REST_LOGIN) {
    doRestLogin(message as OffscreenRestLoginRequest)
      .then(sendResponse)
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true; // async sendResponse
  }
  if (msg.type === OFFSCREEN_DISCLOSURE_STEP_UP) {
    doDisclosureStepUp(message as OffscreenDisclosureStepUpRequest)
      .then(sendResponse)
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true; // async sendResponse
  }
  if (msg.type === OFFSCREEN_APPROVE_SESSION_STEP_UP) {
    doApproveSessionStepUp(message as OffscreenApproveSessionStepUpRequest)
      .then(sendResponse)
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true; // async sendResponse
  }
  if (msg.type === OFFSCREEN_SET_DID_RESOLVER) {
    setResolverVta((message as OffscreenSetDidResolverRequest).activeVta);
    return false; // fire-and-forget
  }
  if (msg.type === OFFSCREEN_START_INBOUND) {
    const req = message as OffscreenStartInboundRequest;
    setResolverVta(req.activeVta);
    // Background sends the full onboarded-VTA set on boot and on every
    // connection change; it doubles as the base of the enrolled-executor set
    // (offscreen has no chrome.storage, so the list is threaded in here).
    knownVtaDids = [...(req.vtaDids ?? [])];
    void reconcileInbound(req.vtaDids ?? []);
    return false; // fire-and-forget
  }
  if (msg.type === OFFSCREEN_GET_STATUS) {
    sendResponse({ mediators: statusSnapshot() });
    return false; // synchronous response
  }
  if (msg.type === OFFSCREEN_TRANSPORT_HEALTH) {
    transportHealthSnapshot()
      .then((result) => sendResponse({ ok: true, result }))
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true; // async sendResponse
  }
  if (msg.type === OFFSCREEN_RUN_DIAGNOSTICS) {
    runDiagnostics((message as OffscreenRunDiagnosticsRequest).vtaDid)
      .then((result) => sendResponse({ ok: true, result }))
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true; // async sendResponse
  }
  if (msg.type === OFFSCREEN_LOCK_WALLET) {
    WebAuthnPrfSecretWrap.lock();
    lockApprovers();
    return false; // fire-and-forget
  }
  if (msg.type === OFFSCREEN_ONBOARD_PREPARE) {
    const req = message as OffscreenOnboardPrepareRequest;
    doOnboardPrepare(req.vtaDid, req.adminScope, req.context, req.personaHolder === true)
      .then((result) => sendResponse({ ok: true, result }))
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true; // async sendResponse
  }
  if (msg.type === OFFSCREEN_ONBOARD_CONTEXTS) {
    doOnboardContexts()
      .then((result) => sendResponse({ ok: true, result }))
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true; // async sendResponse
  }
  if (msg.type === OFFSCREEN_ONBOARD_CONNECT) {
    const req = message as OffscreenOnboardConnectRequest;
    doOnboardConnect({
      context: req.context,
      adminScope: req.adminScope,
      createIfMissing: req.createIfMissing ?? false,
      ...(req.mediatorDid ? { mediatorDid: req.mediatorDid } : {}),
    })
      .then((result) => sendResponse({ ok: true, result }))
      .catch((e: unknown) => {
        // Preserve the structured problem-report fields when the VTA
        // replied with one. The popup branches on `code` to surface
        // recovery UX (e.g. the contextRequired picker); without
        // these fields the message string would have to be regex-
        // parsed, which is fragile. Forwarded verbatim — rewriting a
        // code in transit would mean this hop deciding what it means
        // on behalf of the surface that acts on it.
        const refusal = provisionRefusalOf(e);
        if (refusal) {
          sendResponse({
            ok: false,
            error: refusal.message,
            code: refusal.code,
            candidates: refusal.candidates,
          });
          return;
        }
        // Same reasoning for the one local failure that is recoverable by
        // asking the operator a question rather than by giving up.
        if (e instanceof MediatorRequiredError) {
          sendResponse({ ok: false, error: e.message, code: MEDIATOR_REQUIRED });
          return;
        }
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) });
      });
    return true; // async sendResponse
  }
  if (msg.type === OFFSCREEN_LIST_CONTEXTS) {
    const req = message as { vtaDid: string; restBaseUrl: string };
    doListContexts(req)
      .then((result) => sendResponse({ ok: true, result }))
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true; // async sendResponse
  }
  if (msg.type === OFFSCREEN_LIST_DIDS) {
    const req = message as { vtaDid: string; restBaseUrl: string; contextId?: string };
    doListDids(req)
      .then((result) => sendResponse({ ok: true, result }))
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true; // async sendResponse
  }
  if (msg.type === OFFSCREEN_SET_WAKE) {
    const req = message as OffscreenSetWakeRequest;
    doSetWake(req)
      .then((result) => sendResponse({ ok: true, result }))
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true; // async sendResponse
  }
  if (msg.type === OFFSCREEN_CREATE_CONTEXT) {
    const req = message as OffscreenCreateContextRequest & {
      vtaDid: string;
      restBaseUrl: string;
    };
    doCreateContext(req)
      .then((result) => sendResponse({ ok: true, result }))
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true; // async sendResponse
  }
  if (msg.type === OFFSCREEN_DERIVE_SIGNING_KEY_ID) {
    const req = message as OffscreenDeriveSigningKeyIdRequest;
    doDeriveSigningKeyId(req.did)
      .then((result) => sendResponse({ ok: true, result }))
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true; // async sendResponse
  }
  if (msg.type === OFFSCREEN_UNLOCK_PRF) {
    const req = message as OffscreenUnlockPrfRequest;
    // `chrome.runtime.sendMessage` JSON-serialises payloads, so the
    // bridge carries the PRF output as base64url. Decode at the
    // edge so `doUnlockPrf` sees real Uint8Array bytes (matching
    // what `seedCachedKeyFromPrfOutput` expects).
    let prfOutput: Uint8Array;
    try {
      if (typeof req.prfOutputB64u !== "string" || req.prfOutputB64u.length === 0) {
        throw new Error("prfOutputB64u missing or empty");
      }
      prfOutput = base64url.decode(req.prfOutputB64u);
    } catch (e) {
      sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) });
      return false;
    }
    doUnlockPrf(prfOutput)
      .then(() => sendResponse({ ok: true }))
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true; // async sendResponse
  }
  if (msg.type === OFFSCREEN_APPROVER_STATE) {
    doApproverState((message as { vtaDid: string }).vtaDid)
      .then((result) => sendResponse({ ok: true, result }))
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true; // async sendResponse
  }

  if (msg.type === OFFSCREEN_UNLOCK_APPROVER) {
    const req = message as OffscreenUnlockApproverRequest;
    let prfOutput: Uint8Array;
    try {
      if (typeof req.prfOutputB64u !== "string" || req.prfOutputB64u.length === 0) {
        throw new Error("prfOutputB64u missing or empty");
      }
      if (typeof req.vtaDid !== "string" || !req.vtaDid) {
        throw new Error("vtaDid missing");
      }
      prfOutput = base64url.decode(req.prfOutputB64u);
    } catch (e) {
      sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) });
      return false;
    }
    doUnlockApprover(prfOutput, req.vtaDid)
      .then((r) => sendResponse({ ok: true, approverDid: r.approverDid }))
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true; // async sendResponse
  }
  if (msg.type === OFFSCREEN_WALLET_LOCK_STATE) {
    const req = message as { vtaDid?: string };
    doWalletLockState(req.vtaDid)
      .then((result) => sendResponse({ ok: true, result }))
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true; // async sendResponse
  }
  if (msg.type === OFFSCREEN_FORGET_HOLDER_RECORD) {
    const req = message as { vtaDid: string };
    doForgetHolderRecord(req.vtaDid)
      .then(() => sendResponse({ ok: true }))
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true; // async sendResponse
  }
  if (msg.type === OFFSCREEN_REFRESH_VTA_TRANSPORTS) {
    const req = message as { vtaDid: string };
    doRefreshVtaTransports(req.vtaDid)
      .then((result) => sendResponse({ ok: true, result }))
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true; // async sendResponse
  }
  if (msg.type === OFFSCREEN_HOLDER_STATE) {
    doHolderState()
      .then((result) => sendResponse({ ok: true, result }))
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true; // async sendResponse
  }
  if (msg.type === OFFSCREEN_STEP_UP_APPROVER) {
    doStepUpApprover(message as OffscreenStepUpApproverRequest)
      .then((result) => sendResponse({ ok: true, result }))
      .catch((e: unknown) =>
        sendResponse({
          ok: false,
          error: e instanceof Error ? e.message : String(e),
          ...(typeof (e as { code?: unknown })?.code === "string"
            ? { code: (e as { code: string }).code }
            : {}),
        }),
      );
    return true; // async sendResponse
  }
  if (msg.type === OFFSCREEN_SIGN_TRUST_TASK) {
    const req = message as OffscreenSignTrustTaskRequest;
    doSignTrustTask(req.vtaDid, req.params, req.restBaseUrl)
      .then((result) => sendResponse({ ok: true, result }))
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true; // async sendResponse
  }
  if (msg.type === OFFSCREEN_VERIFY_DID) {
    setResolverVta((message as OffscreenVerifyDidRequest).vta);
    doVerifyDid((message as OffscreenVerifyDidRequest).did)
      .then((result) => sendResponse({ ok: true, result }))
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true; // async sendResponse
  }
  if (msg.type === OFFSCREEN_ELECTIONS_PAGE) {
    // Only the background sends this, after checking the page is the
    // community's portal and, for a ticket or a vote, the person decided in
    // the wallet's window (`elections-page.ts`).
    if (!isExtensionContextSender(sender)) {
      sendResponse({ ok: false, error: "elections work is asked for by the wallet" } satisfies OffscreenElectionsPageResponse);
      return false;
    }
    const req = message as OffscreenElectionsPageRequest;
    runElectionsPageOp(
      {
        async agent(vtaDid, restBaseUrl) {
          const { session, holder, service } = await getVtaSession(vtaDid, restBaseUrl);
          return { sender: session, holder, service };
        },
        identities: (vtaDid, restBaseUrl) => listSelfIssued(vtaDid, restBaseUrl),
        // The member's voter keys are derived in the context their identity
        // here lives in at their agent.
        async contextOf(vtaDid, restBaseUrl, did) {
          const { session, holder, service } = await getVtaSession(vtaDid, restBaseUrl);
          const dids = await didsList(session, { holder, service });
          return dids.find((d) => d.did === did)?.contextId ?? null;
        },
      },
      { vtaDid: req.vtaDid, ...(req.restBaseUrl ? { restBaseUrl: req.restBaseUrl } : {}) },
      req.params,
    )
      .then((result) => sendResponse({ ok: true, result } satisfies OffscreenElectionsPageResponse))
      // The error's code rides along, read off the error here — the one place
      // its class is still known (`page-error.ts`).
      .catch((e: unknown) => sendResponse(pageFailure(e) satisfies OffscreenElectionsPageResponse));
    return true; // async sendResponse
  }
  if (msg.type === OFFSCREEN_PAYMENTS_PAGE) {
    // Only the background sends this, after checking the page is the
    // community's portal and the person approved (`payments-page.ts`).
    if (!isExtensionContextSender(sender)) {
      sendResponse({ ok: false, error: "payments work is asked for by the wallet" } satisfies OffscreenPaymentsPageResponse);
      return false;
    }
    const req = message as OffscreenPaymentsPageRequest;
    runPaymentsPageOp(
      {
        async agent(vtaDid, restBaseUrl) {
          const { session, holder, service } = await getVtaSession(vtaDid, restBaseUrl);
          return { sender: session, holder, service };
        },
        identities: (vtaDid, restBaseUrl) => listSelfIssued(vtaDid, restBaseUrl),
      },
      { vtaDid: req.vtaDid, ...(req.restBaseUrl ? { restBaseUrl: req.restBaseUrl } : {}) },
      req.params,
    )
      .then((result) => sendResponse({ ok: true, result } satisfies OffscreenPaymentsPageResponse))
      .catch((e: unknown) => sendResponse(pageFailure(e) satisfies OffscreenPaymentsPageResponse));
    return true; // async sendResponse
  }
  if (msg.type === OFFSCREEN_GIT_PAGE) {
    // Only the background sends this, after checking the page is the
    // community's portal and the person approved (`git-page.ts`).
    if (!isExtensionContextSender(sender)) {
      sendResponse({ ok: false, error: "git work is asked for by the wallet" } satisfies OffscreenGitPageResponse);
      return false;
    }
    const req = message as OffscreenGitPageRequest;
    runGitPageOp(
      {
        async agent(vtaDid, restBaseUrl) {
          const { session, holder, service } = await getVtaSession(vtaDid, restBaseUrl);
          return { sender: session, holder, service };
        },
        identities: (vtaDid, restBaseUrl) => listSelfIssued(vtaDid, restBaseUrl),
      },
      { vtaDid: req.vtaDid, ...(req.restBaseUrl ? { restBaseUrl: req.restBaseUrl } : {}) },
      req.params,
    )
      .then((result) => sendResponse({ ok: true, result } satisfies OffscreenGitPageResponse))
      .catch((e: unknown) => sendResponse(pageFailure(e) satisfies OffscreenGitPageResponse));
    return true; // async sendResponse
  }
  if (msg.type === OFFSCREEN_DIRECTORY_PAGE) {
    // Only the background sends this, after checking the page is the
    // community's portal (`directory-page.ts`); a content script reaching this
    // listener directly is refused.
    if (!isExtensionContextSender(sender)) {
      sendResponse({
        ok: false,
        error: "directory work is asked for by the wallet",
      } satisfies OffscreenDirectoryPageResponse);
      return false;
    }
    const req = message as OffscreenDirectoryPageRequest;
    runDirectoryPageOp(
      {
        async agent(vtaDid, restBaseUrl) {
          const { session, holder, service } = await getVtaSession(vtaDid, restBaseUrl);
          return { sender: session, holder, service };
        },
        // The sign-in flow's own listing, so the two agree on who the member is.
        identities: (vtaDid, restBaseUrl) => listSelfIssued(vtaDid, restBaseUrl),
        // Where the member's own marks are kept: the context their identity
        // here lives in at their agent.
        async contextOf(vtaDid, restBaseUrl, did) {
          const { session, holder, service } = await getVtaSession(vtaDid, restBaseUrl);
          const dids = await didsList(session, { holder, service });
          return dids.find((d) => d.did === did)?.contextId ?? null;
        },
      },
      { vtaDid: req.vtaDid, ...(req.restBaseUrl ? { restBaseUrl: req.restBaseUrl } : {}) },
      req.params,
    )
      .then((result) => sendResponse({ ok: true, result } satisfies OffscreenDirectoryPageResponse))
      .catch((e: unknown) => sendResponse(pageFailure(e) satisfies OffscreenDirectoryPageResponse));
    return true; // async sendResponse
  }
  if (msg.type === OFFSCREEN_NOTIFICATIONS_PAGE) {
    // Only the background sends this, after checking the page is the
    // community's portal (`notifications-page.ts`); a content script reaching
    // this listener directly is refused.
    if (!isExtensionContextSender(sender)) {
      sendResponse({
        ok: false,
        error: "notifications work is asked for by the wallet",
      } satisfies OffscreenNotificationsPageResponse);
      return false;
    }
    const req = message as OffscreenNotificationsPageRequest;
    runNotificationsPageOp(
      {
        async agent(vtaDid, restBaseUrl) {
          const { session, holder, service } = await getVtaSession(vtaDid, restBaseUrl);
          return { sender: session, holder, service };
        },
        // The sign-in flow's own listing, so the two agree on who the member is.
        identities: (vtaDid, restBaseUrl) => listSelfIssued(vtaDid, restBaseUrl),
        // Notifications are held in the context of the DID they were addressed to.
        async contextOf(vtaDid, restBaseUrl, did) {
          const { session, holder, service } = await getVtaSession(vtaDid, restBaseUrl);
          const dids = await didsList(session, { holder, service });
          return dids.find((d) => d.did === did)?.contextId ?? null;
        },
      },
      { vtaDid: req.vtaDid, ...(req.restBaseUrl ? { restBaseUrl: req.restBaseUrl } : {}) },
      req.params,
    )
      .then((result) => sendResponse({ ok: true, result } satisfies OffscreenNotificationsPageResponse))
      .catch((e: unknown) => sendResponse(pageFailure(e) satisfies OffscreenNotificationsPageResponse));
    return true; // async sendResponse
  }
  if (msg.type === OFFSCREEN_ROOMS_PAGE) {
    // Only the background sends this, after checking the page's portal and
    // grant (`room-page-background.ts`); a content script reaching this
    // listener directly is refused.
    if (!isExtensionContextSender(sender)) {
      sendResponse({ ok: false, error: "room work is asked for by the wallet" } satisfies OffscreenRoomsPageResponse);
      return false;
    }
    const req = message as OffscreenRoomsPageRequest;
    runRoomsPageOp(
      {
        async agent(vtaDid, restBaseUrl) {
          const { session } = await getVtaSession(vtaDid, restBaseUrl);
          const { signing } = await loadHolder(vtaDid);
          return { sender: session, holderDid: signing.did };
        },
        // The identities the member signs in with — the sign-in flow's own
        // listing, so the two agree on who the member is at a community.
        identities: (vtaDid, restBaseUrl) => listSelfIssued(vtaDid, restBaseUrl),
      },
      { vtaDid: req.vtaDid, ...(req.restBaseUrl ? { restBaseUrl: req.restBaseUrl } : {}) },
      req.params,
    )
      .then((result) => sendResponse({ ok: true, result } satisfies OffscreenRoomsPageResponse))
      .catch((e: unknown) => sendResponse(pageFailure(e) satisfies OffscreenRoomsPageResponse));
    return true; // async sendResponse
  }

  if (msg.type === OFFSCREEN_ROOM_OFFERS) {
    // Only the background sends this — for the console, or for a community's
    // own portal after its gates (`room-offers-background.ts`). A content
    // script reaching this listener directly is refused.
    if (!isExtensionContextSender(sender)) {
      sendResponse({ ok: false, error: "room offers are asked for by the wallet" } satisfies OffscreenRoomOffersResponse);
      return false;
    }
    const req = message as OffscreenRoomOffersRequest;
    runRoomOffersOp(
      {
        async agent(vtaDid, restBaseUrl) {
          const { session } = await getVtaSession(vtaDid, restBaseUrl);
          const { signing } = await loadHolder(vtaDid);
          return { sender: session, holderDid: signing.did };
        },
        // Where the member signs in: the sign-in flow's own listing.
        identities: (vtaDid, restBaseUrl) => listSelfIssued(vtaDid, restBaseUrl),
      },
      { vtaDid: req.vtaDid, ...(req.restBaseUrl ? { restBaseUrl: req.restBaseUrl } : {}) },
      req.params,
    )
      .then((result) => sendResponse({ ok: true, result } satisfies OffscreenRoomOffersResponse))
      .catch((e: unknown) =>
        sendResponse({
          ok: false,
          error: e instanceof Error ? e.message : String(e),
          ...(e instanceof OfferOpError && e.code ? { code: e.code } : {}),
        } satisfies OffscreenRoomOffersResponse),
      );
    return true; // async sendResponse
  }

  if (msg.type === OFFSCREEN_ROOM_HOST_ENDPOINT) {
    // Gated like the lens: the console asks this through the background, and
    // a content script reaching the listener directly is refused here.
    if (!isExtensionContextSender(sender)) {
      sendResponse({ ok: false, error: "room files are not page-reachable" } satisfies OffscreenRoomHostEndpointResponse);
      return false;
    }
    resolveRoomHostEndpoint((message as OffscreenRoomHostEndpointRequest).hostDid)
      .then((endpoint) => sendResponse({ ok: true, endpoint } satisfies OffscreenRoomHostEndpointResponse))
      .catch((e: unknown) =>
        sendResponse({
          ok: false,
          error: e instanceof Error ? e.message : String(e),
          ...(isNoTrustTaskService(e) ? { code: "noTrustTaskService" } : {}),
        } satisfies OffscreenRoomHostEndpointResponse),
      );
    return true; // async sendResponse
  }
  if (msg.type === OFFSCREEN_MEDIATOR) {
    // The background gates the console on `sender.url`; this listener is also
    // reachable directly by any content script (it carries our extension id),
    // so the gate is repeated here rather than trusted to have happened.
    if (!isExtensionContextSender(sender)) {
      sendResponse({ ok: false, error: "mediator surface is not page-reachable" });
      return false;
    }
    doMediatorOp((message as OffscreenMediatorRequest).op)
      .then((result) => sendResponse({ ok: true, result } satisfies RuntimeMediatorResponse))
      .catch((e: unknown) => sendResponse(mediatorFailure(e)));
    return true; // async sendResponse
  }
  if (msg.type === OFFSCREEN_REQUEST_TASK) {
    // `relayFailure`, not the `e.message` collapse every other branch here
    // uses. This is the one branch whose caller may be the management console,
    // and the console is a program: it needs the agent's stable code and its
    // structured details to tell one refusal from another (R3.7). The other
    // branches answer wallet UI that only ever renders prose, so widening them
    // would buy nothing and put more of the agent's internal reasoning on
    // surfaces that have no use for it.
    //
    // The page path shares this reply and must NOT keep the extra members —
    // `handleRequestTask` in `background.ts` narrows them off on the way out.
    doRequestTask(message as OffscreenRequestTaskRequest)
      .then((result) => sendResponse({ ok: true, result }))
      .catch((e: unknown) => sendResponse(relayFailure(e)));
    return true; // async sendResponse
  }
  if (msg.type === OFFSCREEN_VAULT_LIST) {
    doVaultList(message as OffscreenVaultListRequest)
      .then((result) => sendResponse({ ok: true, result }))
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true; // async sendResponse
  }
  if (msg.type === OFFSCREEN_VAULT_UPSERT) {
    doVaultUpsert(message as OffscreenVaultUpsertRequest)
      .then((result) => sendResponse({ ok: true, result }))
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true;
  }
  if (msg.type === OFFSCREEN_VAULT_DELETE) {
    doVaultDelete(message as OffscreenVaultDeleteRequest)
      .then((result) => sendResponse({ ok: true, result }))
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true;
  }
  if (msg.type === OFFSCREEN_VAULT_RELEASE) {
    doVaultRelease(message as OffscreenVaultReleaseRequest)
      .then((result) => sendResponse({ ok: true, result }))
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true;
  }
  if (msg.type === OFFSCREEN_VAULT_PROXY_LOGIN) {
    doVaultProxyLogin(message as OffscreenVaultProxyLoginRequest)
      .then((result) => sendResponse({ ok: true, result }))
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true;
  }
  return false;
});

// ─── Transport-agnostic VTA session (DIDComm-preferred, REST fallback) ───
//
// Vault / device / dids / contexts trust-task ops run over whatever transport
// the VTA advertises, priority DIDComm > REST (TSP later). This is what makes a
// DIDComm-only VTA usable for these flows — no #vta-rest required.
//
// The DIDComm channel rides the warm mediator-session pool (`getWarmSession`,
// below) — the same authenticated, live-delivery session the DIDComm login /
// step-up / confirm paths reuse, with transparent reconnect. So the popup's
// repeated ops don't re-authenticate to the mediator per call.

interface VtaSessionHandle {
  session: VtaSession;
  holder: Identity;
  service: Awaited<ReturnType<typeof resolveKeyAgreement>>;
  /** The warm DIDComm session to the VTA's mediator, when the VTA advertises
   *  DIDComm. The same-browser consent relay reuses it to forward a signed
   *  `task-consent/decision` — the worker's own enrolled channel, so no separate
   *  approver mediator session is needed. Absent for REST-only VTAs. */
  didcommConn?: MediatorConnection;
}

/** The identity a session speaks as. Almost always the wallet's holder — the
 *  exception is onboarding, which speaks as the operator-granted ephemeral
 *  because the holder it is about to mint does not exist yet. */
interface SessionIdentity {
  holder: Identity;
  /** The wallet's own key. This is the **transport** identity — TSP seals from
   *  it, the mediator authenticates it — and, by default, what signs outbound
   *  documents too. */
  signing: SigningIdentity;
  // There is deliberately no separate document signer. The VTA, the VTC and
  // the RPs act on a DIDComm or TSP document only when its proven signer is the
  // transport sender (VTI #1739, affinidi-webvh-service #213), and a session
  // sends as `holder`, so it signs as the holder too. A per-site persona, whose
  // keys live at the VTA, therefore has no DIDComm or TSP session here; it signs
  // in over REST (`doRestLogin`).
}

/** How an identity reaches a mediator.
 *
 *  Injected rather than assumed, because the warm pool ({@link getWarmSession})
 *  authenticates as the **holder** — it calls `loadHolder` itself. Handing the
 *  onboarding ephemeral a pooled connection would send its provisioning request
 *  under a DID the operator never granted. */
type MediatorConnector = (mediatorDid: string) => Promise<MediatorConnection>;

// ─── Transport health: what a session build actually observed ───
//
// `buildVtaSession` is the only place that knows whether a channel was really
// built or quietly skipped, and until this existed it knew it for the length
// of one `console.warn`. The UI then derived its "transport in use" line from
// the DID document instead, and named transports that had never carried a
// byte. Recording the observation here is what makes that line honest — see
// the header of `transports.ts`.
//
// Keyed by VTA DID. Module scope, so it shares the offscreen document's
// lifetime: MV3 may tear the document down at any moment, and losing this is
// harmless — it is an observation cache, not state anything depends on. An
// absent entry means "not observed yet", which the UI renders differently
// from "down".
const vtaTransportHealth = new Map<string, TransportHealth>();

// Which agents' mediator channels are sitting out after a reply timeout. Module
// scope for the same reason as the health map: losing it to a teardown costs
// one more timeout before the fallback is taken again. See
// `mediator-fallback.ts`.
const mediatorFallback = new MediatorFallback();

// The TSP relationships this wallet holds, for every channel this document
// builds. A channel is built per request, and each used to get its own empty
// store from `TspChannel`'s default, so every request re-invited the VTA and
// waited up to five seconds for an accept before sending. Concurrent requests
// each invited too, and the VTA, whose accept to the first moves it to
// `Bidirectional`, refused the second (`SendAccept in state Bidirectional`).
// One store makes the second request see the first invite and go straight on.
//
// Still memory, for the life of this document, which keeps the reason the
// default is in-memory: a VTA that restarts forgets us, and so do we on our
// next teardown, so we re-invite rather than send into silence. A send that
// times out still clears the record (`forgetOnFailure`), so a VTA that forgot
// us mid-session is re-invited on the next request. Records are keyed on the
// (holder, VTA) pair, so agents never share one.
const tspRelationships = new MemoryRelationshipStore();

function recordTransport(
  vtaDid: string,
  transport: Transport,
  observation: TransportObservation,
): void {
  const current = vtaTransportHealth.get(vtaDid) ?? {};
  vtaTransportHealth.set(vtaDid, { ...current, [transport]: observation });
}

/** Snapshot for the UI, shaped as the bridge declares it. */
async function transportHealthSnapshot(): Promise<TransportHealthResult> {
  const byVta: TransportHealthResult["byVta"] = {};
  const now = Date.now();
  for (const [vtaDid, health] of vtaTransportHealth) {
    byVta[vtaDid] = withExpiredFallbackDropped(health, mediatorFallback.isAnySittingOut(vtaDid, now));
  }
  // Whether a session is an inbox decides whether a dead one is "an outbound
  // channel fell back" or "this agent can no longer reach us". Matched on the
  // (agent, relay) PAIR: with one relay per agent, the same mediator DID can
  // be one agent's inbox and another's outbound channel.
  const inboxes = await allInboxes();
  const sessions = statusSnapshot().map((s) => ({
    ...s,
    isInbox: inboxes.get(s.vtaDid) === s.mediatorDid,
  }));
  return { byVta, sessions };
}

/**
 * Record a channel as down, then work out *why* in the background.
 *
 * Two steps on purpose. The state is recorded synchronously so the UI is
 * never briefly wrong about whether a transport works, while the diagnosis
 * needs a network round-trip (resolve the mediator, probe it) that the
 * session build must not wait on — this runs on a path where something has
 * already failed and the caller is owed its answer promptly.
 */
function noteTransportDown(
  vtaDid: string,
  transport: Transport,
  mediatorDid: string | undefined,
  err: unknown,
): void {
  const message = err instanceof Error ? err.message : String(err);
  console.warn(`[pnm ${transport.toLowerCase()}] skipping ${transport} channel:`, message);
  recordTransport(vtaDid, transport, { state: "down", detail: message });
  void diagnoseTransportDown(vtaDid, transport, mediatorDid, err);
}

/** Resolve the mediator, probe it, and upgrade the recorded reason from the
 *  browser's opaque `Failed to fetch` to something actionable. Never throws:
 *  a diagnosis that fails leaves the already-recorded raw message in place,
 *  which is exactly what the wallet used to report. */
async function diagnoseTransportDown(
  vtaDid: string,
  transport: Transport,
  mediatorDid: string | undefined,
  err: unknown,
): Promise<void> {
  try {
    // A short leash: this is a diagnostic running behind a failure the user
    // is already waiting on the consequences of, not a request that matters.
    const fetchImpl = withFetchTimeout(undefined, 5_000);

    let probeUrl: string | undefined;
    if (mediatorDid) {
      // The auth endpoint is the exact URL that just failed, so probing it
      // asks about the thing that broke rather than a health route that may
      // be served by something else. It answers `405` to the probe's GET —
      // irrelevant, since an opaque response only has to exist.
      probeUrl = await resolveMediatorEndpoint(mediatorDid, { netPolicy: walletNetPolicy() })
        .then((m) => m.authEndpoint)
        .catch(() => undefined);
    }

    const reachable: Reachability = probeUrl
      ? await probeReachable(probeUrl, fetchImpl)
      : "unprobed";

    const host = originOf(probeUrl);
    const origin = extensionOrigin();
    const diagnosis = classifyTransportFailure({
      error: err,
      reachable,
      ...(host ? { host } : {}),
      ...(origin ? { origin } : {}),
    });

    // Only overwrite while this transport is still the one we diagnosed as
    // down. A rebuild that succeeded in the meantime must not be reverted to
    // a stale failure.
    if (vtaTransportHealth.get(vtaDid)?.[transport]?.state !== "down") return;
    recordTransport(vtaDid, transport, {
      state: "down",
      code: diagnosis.code,
      detail: diagnosis.remediation
        ? `${diagnosis.detail} ${diagnosis.remediation}`
        : diagnosis.detail,
    });
    console.warn(`[pnm ${transport.toLowerCase()}] ${diagnosis.code}: ${diagnosis.detail}`);
  } catch {
    /* diagnosis is best-effort; the raw message stands */
  }
}

/** This extension's own origin, for a message an operator has to paste into a
 *  config file. `chrome.runtime` is one of the few APIs an offscreen document
 *  does have. */
function extensionOrigin(): string | undefined {
  try {
    return new URL(chrome.runtime.getURL("")).origin;
  } catch {
    return undefined;
  }
}

// ─── Connection self-test ───
//
// Walks the chain a wallet depends on and names the broken link. Written
// because diagnosing the failure it was built for — a mediator whose CORS
// allowlist did not carry this extension's origin — required leaving the
// wallet entirely and running `curl` against someone else's server. Every
// check here is something the wallet can ask on its own behalf, from its own
// origin, which is the only place the answer is true: the same request from a
// terminal succeeds, because `curl` sends no `Origin` header.
//
// Read-only throughout. Nothing here authenticates, mutates, or spends a
// credential — a diagnostic that changes state is one people are afraid to
// run, and this one has to be safe to hand to a stranger mid-incident.

/** Does a CORS-governed request to `url` succeed from this extension's origin?
 *
 *  A plain GET, deliberately: no custom headers means no preflight, so the
 *  browser checks `Access-Control-Allow-Origin` on the actual response and a
 *  refusal surfaces exactly as it does on the real path. The **status does not
 *  matter** — a `405` from a POST-only auth route is a complete pass, because
 *  reading any status at all proves the origin was allowed. It is therefore
 *  not returned: nothing can do anything useful with it, and the one place it
 *  was used put a `405` next to a green PASS in a security self-test, which
 *  reads as a contradiction. That the status is irrelevant is also why this
 *  cannot be replaced by hitting a health endpoint: the probe must be governed
 *  by the same policy as the request that fails. */
async function checkCorsReachable(
  url: string,
  fetchImpl: typeof fetch,
): Promise<{ ok: boolean; error?: unknown }> {
  try {
    await fetchImpl(url, { method: "GET", cache: "no-store" });
    return { ok: true };
  } catch (err: unknown) {
    return { ok: false, error: err };
  }
}

/** One mediator's three checks: does its DID resolve, is it up, will it talk
 *  to us. They are ordered so a failure explains the checks below it. */
async function diagnoseMediator(
  label: string,
  mediatorDid: string,
  fetchImpl: typeof fetch,
  origin: string | undefined,
): Promise<DiagnosticCheck[]> {
  const checks: DiagnosticCheck[] = [];
  const idBase = `mediator.${label}`;

  let authEndpoint: string | undefined;
  try {
    // The self-test resolves under the SAME policy the real path uses, so a
    // mediator this wallet would refuse to dial reports as refused here rather
    // than passing a check the wallet will not honour.
    authEndpoint = (
      await resolveMediatorEndpoint(mediatorDid, { netPolicy: walletNetPolicy() })
    ).authEndpoint;
    checks.push({
      id: `${idBase}.resolve`,
      label: `${label} mediator DID resolves`,
      status: "pass",
      detail: `${mediatorDid} → ${originOf(authEndpoint) ?? authEndpoint}`,
    });
  } catch (err: unknown) {
    checks.push({
      id: `${idBase}.resolve`,
      label: `${label} mediator DID resolves`,
      status: "fail",
      detail: err instanceof Error ? err.message : String(err),
      remediation: "The mediator's DID document must resolve and advertise a WebSocket endpoint.",
    });
    return checks; // nothing below can be attempted without an endpoint
  }

  const host = originOf(authEndpoint);
  const cors = await checkCorsReachable(authEndpoint, fetchImpl);
  if (cors.ok) {
    checks.push({
      id: `${idBase}.origin`,
      label: `${label} mediator accepts this wallet's origin`,
      status: "pass",
      // No status code on a pass. It used to name one, reasoning that seeing
      // the number would make it obvious a 4xx is expected and not the thing
      // being tested. It did the opposite: a security self-test reporting
      // "PASS … HTTP 405" reads as a contradiction, and the first person to
      // look at it asked what was broken. Nothing is — a `GET` against the
      // auth endpoint is answered 405 because it wants a `POST`, and ANY
      // status is a pass here, since reading a status at all is what proves
      // the origin was allowed (a CORS refusal has no status to read). The
      // number answers a question nobody asked, in a place where an
      // unexplained number reads as a fault. Failures still carry their
      // detail and a `code`, which is where it is diagnostic.
      detail: `${host} answered a request carrying this extension's origin.`,
    });
    return checks;
  }

  // Refused or unreachable — the probe separates them.
  const reachable = await probeReachable(authEndpoint, fetchImpl);
  const d = classifyTransportFailure({
    error: cors.error,
    reachable,
    ...(host ? { host } : {}),
    ...(origin ? { origin } : {}),
  });
  checks.push({
    id: `${idBase}.origin`,
    label: `${label} mediator accepts this wallet's origin`,
    status: "fail",
    detail: d.detail,
    code: d.code,
    ...(d.remediation ? { remediation: d.remediation } : {}),
  });
  return checks;
}

/** Run the self-test for one VTA. Never throws for a *check* failure — a
 *  failed check is a result, and a report that aborts at the first problem
 *  hides the others. */
async function runDiagnostics(vtaDid: string): Promise<DiagnosticsReport> {
  // Bounded, and shorter than a real request: someone is watching this run.
  // Guarded like every other dial of an endpoint this wallet did not choose:
  // the VTA's REST URL comes out of its DID document, and a self-test is not
  // a reason to reach a host the real path would refuse.
  const fetchImpl = netGuard.guardedFetch(withFetchTimeout(undefined, 8_000), {
    ...walletNetPolicy(),
    label: "self-test endpoint",
  }) as typeof fetch;
  const origin = extensionOrigin();
  const checks: DiagnosticCheck[] = [];

  let services: VtaServices | undefined;
  try {
    services = await resolveVtaServices(vtaDid);
    const advertised = [
      services.tsp ? "TSP" : null,
      services.didcomm ? "DIDComm" : null,
      services.rest ? "REST" : null,
    ].filter(Boolean);
    checks.push({
      id: "vta.resolve",
      label: "Trust agent DID resolves",
      status: "pass",
      detail: `Advertises ${advertised.join(", ") || "no transport"}.`,
    });
  } catch (err: unknown) {
    checks.push({
      id: "vta.resolve",
      label: "Trust agent DID resolves",
      status: "fail",
      detail: err instanceof Error ? err.message : String(err),
    });
    return { vtaDid, extensionOrigin: origin ?? "unknown", generatedAt: new Date().toISOString(), checks };
  }

  // Both transports usually name the same mediator; check it once and say so,
  // rather than reporting one host's failure twice as if they were two faults.
  const mediators = new Map<string, string[]>();
  if (services.tsp) mediators.set(services.tsp.mediatorDid, ["TSP"]);
  if (services.didcomm) {
    mediators.set(services.didcomm.mediatorDid, [
      ...(mediators.get(services.didcomm.mediatorDid) ?? []),
      "DIDComm",
    ]);
  }
  for (const [mediatorDid, uses] of mediators) {
    checks.push(...(await diagnoseMediator(uses.join("+"), mediatorDid, fetchImpl, origin)));
  }
  if (mediators.size === 0) {
    checks.push({
      id: "mediator.none",
      label: "Mediator",
      status: "skip",
      detail: "This agent advertises no mediator — REST only, and nothing can be pushed to this wallet.",
    });
  }

  // This agent's inbox — the session whose death means its consent prompts
  // never arrive — checked separately from the transports above, which are
  // about reaching the agent rather than being reached by it.
  const inbox = await inboxMediatorFor(vtaDid);
  if (!inbox) {
    // The self-test's whole job is to answer "can this wallet be reached?"
    // from the one place the answer is true. No inbox is the loudest possible
    // No, and it used to be unreachable here because the setting fell back to
    // a hardcoded relay — so the report would go on to prove a demo host in
    // another deployment was healthy and call that a pass.
    checks.push({
      id: "inbox.unset",
      label: "This agent's inbox",
      status: "fail",
      detail:
        "No inbox relay is configured for this agent, so it cannot push to this " +
        "wallet — its consent requests and approvals will never arrive.",
      remediation:
        "Reconnect to this agent to adopt its relay automatically, or set one under " +
        "Setup → Message routing. If the agent advertises no mediator at all, it " +
        "cannot push to a wallet at all and one must be configured by hand.",
    });
  } else if (agentRelayMediator(services) && inbox !== agentRelayMediator(services)) {
    // Reachable when an operator pinned a relay by hand. Worth saying plainly:
    // the wallet publishes its inbox to nobody (a `did:key` holder carries no
    // service endpoint), so an agent pushes through the relay IT knows. A
    // wallet listening somewhere else is listening where nothing arrives.
    checks.push(...(await diagnoseMediator("inbox", inbox, fetchImpl, origin)));
    checks.push({
      id: "inbox.mismatch",
      label: "This agent's inbox is not the relay it pushes through",
      status: "warn",
      detail:
        `This wallet listens for this agent at ${inbox}, but the agent advertises ` +
        `${agentRelayMediator(services)}. Nothing tells it to use the first, so its ` +
        "messages are handed to the second and never picked up.",
      remediation:
        "Clear the manual relay under Setup → Message routing so the wallet follows " +
        "the agent, unless you know this relay reaches it.",
    });
  } else if (!mediators.has(inbox)) {
    checks.push(...(await diagnoseMediator("inbox", inbox, fetchImpl, origin)));
  }

  if (services.rest) {
    const restUrl = services.rest.baseUrl;
    const cors = await checkCorsReachable(restUrl, fetchImpl);
    if (cors.ok) {
      checks.push({
        id: "vta.rest",
        label: "Trust agent REST accepts this wallet's origin",
        status: "pass",
        // Same wording as the mediator check above, and for the same reason —
        // this one also dropped the "with this extension's origin" clause, so
        // it read as a bare status with nothing saying what had been proven.
        detail: `${originOf(restUrl) ?? restUrl} answered a request carrying this extension's origin.`,
      });
    } else {
      const reachable = await probeReachable(restUrl, fetchImpl);
      const d = classifyTransportFailure({
        error: cors.error,
        reachable,
        ...(originOf(restUrl) ? { host: originOf(restUrl)! } : {}),
        ...(origin ? { origin } : {}),
      });
      checks.push({
        id: "vta.rest",
        label: "Trust agent REST accepts this wallet's origin",
        status: "fail",
        detail: d.detail,
        code: d.code,
        remediation:
          "vta-service applies an origin allowlist — add this origin to `[server] cors_origins` " +
          "in its config.toml and restart. The wallet also needs a host permission for this " +
          "origin, which Setup requests.",
      });
    }
  }

  // Inbox liveness, from the session pool rather than a fresh probe: whether
  // the listener is up right now is the question, and opening a second one to
  // ask would answer about the probe instead.
  const live = statusSnapshot().filter((s) => s.vtaDid === vtaDid && s.state === "live");
  checks.push(
    live.length > 0
      ? {
          id: "inbox.session",
          label: "Inbox session is live",
          status: "pass",
          detail: `${live.length} mediator session(s) open for this agent.`,
        }
      : {
          id: "inbox.session",
          label: "Inbox session is live",
          status: "warn",
          detail:
            "No mediator session is open for this agent. Nothing pushed to this wallet " +
            "will arrive — including approval requests — until one is.",
        },
  );

  checks.push(...(await roundTripChecks(vtaDid, services)));

  return {
    vtaDid,
    extensionOrigin: origin ?? "unknown",
    generatedAt: new Date().toISOString(),
    checks,
  };
}

/** How long one self-test request may wait. Shorter than a real request's 30 s
 *  so the panel answers while someone is watching, and long enough that a
 *  healthy agent behind a mediator is never failed by it. */
const ROUND_TRIP_TIMEOUT_MS = 12_000;

/**
 * One timed `auth/whoami` per advertised transport, each over a session built
 * with only that transport — so the report says which path answers rather than
 * which one the session happened to pick. Run one after another: they share
 * the warm mediator socket, and a probe that times out evicts it.
 */
async function roundTripChecks(
  vtaDid: string,
  services: VtaServices | undefined,
): Promise<DiagnosticCheck[]> {
  if (!services) return [];
  const { preferTsp } = await getSettings();
  let who: SessionIdentity;
  try {
    const { identity: holder, signing } = await loadHolder(vtaDid);
    who = { holder, signing };
  } catch (err) {
    const reason = `This wallet's identity for the agent could not be loaded: ${err instanceof Error ? err.message : String(err)}`;
    return (["TSP", "DIDComm", "REST"] as const)
      .filter((t) => (t === "TSP" ? services.tsp : t === "DIDComm" ? services.didcomm : services.rest))
      .map((t) => roundTripCheck(t, { kind: "skipped", reason }));
  }
  const probes: [Transport, VtaServices | undefined, string | undefined][] = [
    ["TSP", services.tsp ? { tsp: services.tsp } : undefined, preferTsp ? undefined : "Prefer TSP is off, so this wallet does not use it."],
    ["DIDComm", services.didcomm ? { didcomm: services.didcomm } : undefined, undefined],
    ["REST", services.rest ? { rest: services.rest } : undefined, undefined],
  ];
  const out: DiagnosticCheck[] = [];
  for (const [transport, only, skipReason] of probes) {
    if (!only) continue;
    if (skipReason) {
      out.push(roundTripCheck(transport, { kind: "skipped", reason: skipReason }));
      continue;
    }
    let outcome: ProbeOutcome;
    try {
      const { session, holder, service } = await buildVtaSession(
        vtaDid,
        who,
        (mediatorDid) => getWarmSession(mediatorDid, vtaDid),
        { services: only, probe: true },
      );
      outcome = await probeRoundTrip(session, {
        holder,
        service,
        timeoutMs: ROUND_TRIP_TIMEOUT_MS,
      });
    } catch (err) {
      // The channel could not be built at all — the mediator refused the
      // handshake, say. That is a failure of this path, not a skip.
      outcome = { kind: "failed", ms: 0, message: err instanceof Error ? err.message : String(err) };
    }
    out.push(roundTripCheck(transport, outcome));
  }
  return out;
}

// Build a VtaSession for `vtaDid` honouring the advertised transports
// (TSP > DIDComm > REST). `restBaseUrl` (from the popup's connection state) is
// used when present; otherwise we fall back to the VTA's advertised #vta-rest.
// A VTA that advertises only one transport yields a single-channel session; a
// VTA advertising several prefers TSP, then DIDComm, then REST, with safe
// fallback to the next when a higher-priority channel can't carry the task.
async function buildVtaSession(
  vtaDid: string,
  who: SessionIdentity,
  connect: MediatorConnector,
  opts: {
    restBaseUrl?: string;
    /** Order DIDComm ahead of TSP. Set by onboarding — see that call site for
     *  why the ephemeral does not lead with TSP. */
    didcommFirst?: boolean;
    /** Transports to build channels for. Defaults to what the VTA's document
     *  advertises; onboarding passes its own so an operator-supplied mediator
     *  can stand in for a DIDComm service a bare `did:peer` VTA has no document
     *  to declare. */
    services?: VtaServices;
    /** A self-test probe: build the channels the services name even when a
     *  recent timeout has the mediator ones sitting out. The point of a probe
     *  is to ask the path that live traffic is avoiding. */
    probe?: boolean;
  } = {},
): Promise<VtaSessionHandle> {
  const { holder, signing } = who;
  const restBaseUrl = opts.restBaseUrl;
  const service = await resolveKeyAgreement(vtaDid);
  const services = opts.services ?? (await resolveVtaServices(vtaDid));

  const channels: TrustTaskChannel[] = [];
  const rest = restBaseUrl || services.rest?.baseUrl;
  // A mediator channel sits out after a reply timeout, but only when REST is
  // there to take the traffic. Without it, skipping would turn a slow failure
  // into a certain one.
  let fellBack = false;
  const sittingOut = (transport: Transport, mediatorDid: string): boolean => {
    if (opts.probe) return false;
    if (!rest || !mediatorFallback.isSittingOut(vtaDid, mediatorDid, Date.now())) return false;
    recordTransport(vtaDid, transport, {
      state: "down",
      code: TRANSPORT_DIAGNOSIS.noReply,
      detail: noReplyDetail(mediatorDid),
    });
    fellBack = true;
    return true;
  };
  // TSP is the highest-priority transport. It rides the SAME warm mediator
  // socket as DIDComm (the mediator multiplexes both — binary 0xF8 → TSP, text
  // → DIDComm), so there is no second socket to conflict with the wallet's
  // DIDComm inbox. The Trust-Task envelope is sealed end-to-end to the VTA and
  // sent as a binary frame; the reply arrives back on the same session.
  //
  // Gated behind the `preferTsp` setting (default ON). A TSP reply timeout is a
  // hard failure (a mutation may already have applied) rather than a fall-back,
  // so an operator can turn TSP off to pin a VTA to DIDComm/REST if a given
  // mediator's TSP delivery misbehaves.
  const { preferTsp } = await getSettings();
  if (preferTsp && services.tsp && !sittingOut("TSP", services.tsp.mediatorDid)) {
    try {
      const vtaTsp = await resolveVtaTspEndpoint(vtaDid);
      // Same mediator as DIDComm in practice; getWarmSession is pooled by
      // (mediator, vtaDid) so this shares the one socket.
      const conn = await connect(services.tsp.mediatorDid);
      channels.push(
        new TspChannel({
          transport: new MediatorSessionTspTransport({ connection: conn }),
          holder: tspHolderIdentityFromSecret(holder.did, signing.privateKey),
          // Outer TSP envelope and inner Trust-Task proof are separate
          // signatures, and not redundant: the outer one authenticates the
          // *sender of the frame*, and SPEC §7.2 item 7 admits no transport
          // substitute for a proof over the document itself. They are made
          // with the same key, though: the consumer acts on the document only
          // when its proven signer is the TSP sender (VTI #1739).
          signing,
          vta: vtaTsp,
          relationships: tspRelationships,
        }),
      );
      recordTransport(vtaDid, "TSP", { state: "up" });
    } catch (err) {
      // Resolution failure (e.g. the VTA advertises #tsp but its keys don't
      // resolve) shouldn't kill the session — DIDComm/REST still work. It is
      // still recorded and diagnosed: a silent fallback that nothing reports
      // is how a wallet ends up claiming a transport it is not using.
      noteTransportDown(vtaDid, "TSP", services.tsp.mediatorDid, err);
    }
  }
  let didcommConn: MediatorConnection | undefined;
  if (services.didcomm && !sittingOut("DIDComm", services.didcomm.mediatorDid)) {
    // A mediator we cannot reach skips its channel rather than failing the
    // whole session, mirroring the TSP branch above. Safe for the same reason:
    // this is *pre-send*, so nothing has been dispatched and nothing can have
    // been applied twice — the distinction `VtaSession` draws when it falls
    // back on `e.client.unsupported` but never on a post-send failure.
    const didcommMediator = services.didcomm.mediatorDid;
    const conn = await connect(didcommMediator).catch((err: unknown) => {
      noteTransportDown(vtaDid, "DIDComm", didcommMediator, err);
      return undefined;
    });
    if (conn) {
      recordTransport(vtaDid, "DIDComm", { state: "up" });
      didcommConn = conn;
      const bridge = new MediatorSessionBridge(conn);
      // Encrypt/route to the REAL VTA (`service`), NOT `conn.vta`: the warm
      // session seeds `conn.vta` with the holder's own DID as a harmless
      // placeholder (it's a shared session with no fixed peer), so each op must
      // supply its own VTA target. Using `conn.vta` here would authcrypt+forward
      // the request back to the holder.
      channels.push(
        new DidcommVtaTransport({
          bridge,
          holder,
          signing,
          vta: service,
          mediator: conn.mediator,
        }),
      );
    }
  }
  if (rest) {
    channels.push(
      new RestChannel({
        baseUrl: rest,
        holder,
        signing,
        service,
        netPolicy: walletNetPolicy(),
      }),
    );
    // Deliberately `"unknown"`, not `"up"`. A `RestChannel` is built from a
    // URL without contacting anything, so construction is not evidence — and
    // a REST channel that turns out to be unreachable fails the caller's
    // request visibly, rather than degrading silently the way a skipped
    // mediator channel does.
    recordTransport(vtaDid, "REST", { state: "unknown" });
  }
  if (channels.length === 0) {
    throw new Error(`${vtaDid} advertises no usable transport (#tsp, #vta-didcomm or #vta-rest)`);
  }
  if (fellBack) {
    console.warn("[pnm mediator] no reply recently from", vtaDid, "through its mediator; using REST");
    if (mediatorFallback.claimNotification(vtaDid, Date.now())) {
      const { title, message } = fallbackNotification(agentLabel(vtaDid));
      notifyUser(title, message);
    }
  }
  // `channels` is already in priority order; onboarding asks for DIDComm to
  // lead instead. A stable partition, so everything else keeps its order.
  const ordered = opts.didcommFirst
    ? [
        ...channels.filter((c) => c.kind === "didcomm"),
        ...channels.filter((c) => c.kind !== "didcomm"),
      ]
    : channels;
  return {
    session: new VtaSession(ordered),
    holder,
    service,
    ...(didcommConn ? { didcommConn } : {}),
  };
}

// ─── Wallet sign-in from a trigger link ───
//
// `SignInFlows` (sign-in-flows.ts) runs the protocol; this wires it to the
// holder's VTA session. `K_a` lives inside it, in this document's memory only:
// if the document is torn down mid-flow the key is gone and the request simply
// expires at the community, which is the correct failure for a throwaway key.
/**
 * Every `didSelfIssued` vault entry, read to the end: the identities the
 * member signs in with, and where. The community's DID is not sent as a
 * filter: the match happens here (VTI-LNK-073). Shared by the sign-in flow
 * and a portal's room shares, so both agree on who the member is there.
 */
async function listSelfIssued(vtaDid: string, restBaseUrl?: string): Promise<SignInVaultEntry[]> {
  const { session, holder, service } = await getVtaSession(vtaDid, restBaseUrl);
  return collectPages<SignInVaultEntry>("vault/list (didSelfIssued)", async (cursor) => {
    const page = await vaultList(session, {
      holder,
      service,
      filter: { secretKind: "didSelfIssued", ...(cursor ? { cursor } : {}) },
    });
    return {
      items: page.entries as unknown as SignInVaultEntry[],
      ...(page.nextCursor !== undefined ? { nextCursor: page.nextCursor } : {}),
    };
  });
}

/** `vault/sign-trust-task` as the principal of one vault entry: what a
 *  community reads the member from (a join request, a step-up answer). The
 *  door is the VTA's signing classification's (VTI-KEY-089, {@link signAsEntry}). */
async function signTaskAsEntry(
  vtaDid: string,
  restBaseUrl: string | undefined,
  entryId: string,
  unsigned: unknown,
): Promise<unknown> {
  return signAsEntry(vtaDid, restBaseUrl, entryId, unsigned as Record<string, unknown>);
}

// ─── Approvals signed as a held identity (VTI-KEY-089, item 7a) ───
//
// The member's agent signs an approving `auth/step-up/approve-response` or
// `task-consent/decision` as an identity it holds only through
// `vault/sign-trust-task/0.4`, on the principal's user verification of exactly
// that envelope: a `task-consent/decision/0.3` signed by this browser's UV key
// (unsealed by the passkey's PRF output) or by this device with a PIN's proof.
// Every place the wallet asks the agent to sign as an entry comes through
// `signAsEntry`, which reads the door from the same classification the agent
// reads (`vaultSigningDoor`): everything else goes to 0.2 as before, a
// declining approval of a version signed for `authentication` to 0.4 without
// user verification, and a type the member signs on their own device is
// refused before anything is sent. The verification runs in the sign-in
// window (`approval-uv-flows.ts`), opened by the background for this document.

const approvalUvFlows = new ApprovalUvFlows();

/** Sign `unsigned` as the principal of vault entry `entryId`, at the door the
 *  agent's signing classification names for it. */
async function signAsEntry(
  vtaDid: string,
  restBaseUrl: string | undefined,
  entryId: string,
  unsigned: Record<string, unknown>,
): Promise<TrustTaskEnvelope> {
  const door = vaultSigningDoor(unsigned);
  if (door.door !== "0.4" || !door.userVerification) {
    const { session, holder, service } = await getVtaSession(vtaDid, restBaseUrl);
    // 0.2, a declining approval at 0.4, or a refusal: `vaultSignApproval`
    // picks the door and refuses before sending what no door signs.
    return vaultSignApproval(session, {
      holder,
      service,
      entryId,
      unsignedEnvelope: unsigned as unknown as TrustTaskEnvelope,
    });
  }
  const signed = await approvalUvFlows.run({
    vtaDid,
    unsigned,
    subject: {
      identity: String(unsigned.issuer ?? ""),
      recipient: String(unsigned.recipient ?? ""),
      what: approvalWhat(unsigned),
    },
    deps: {
      uvMethod: async () => (await uvEnrolmentOrRecovered(signInUvDeps(), vtaDid, restBaseUrl))?.kind,
      enrolUvKey: (prfOutput) => enrolUvKeyAt(vtaDid, restBaseUrl, prfOutput),
      enrolPin: async (pin) => (await enrolPin(signInUvDeps(), vtaDid, restBaseUrl, pin)).key,
      sign: (uv) =>
        asEnrolledDevice(vtaDid, restBaseUrl, async () => {
          // Fetched here, after the person has confirmed, not before the
          // wait: a session taken before the window opened may have gone
          // stale while they decided.
          const { session, holder, service } = await getVtaSession(vtaDid, restBaseUrl);
          const sign = async () =>
            vaultSignApproval(session, {
              holder,
              service,
              entryId,
              unsignedEnvelope: unsigned as unknown as TrustTaskEnvelope,
              userVerification: await userVerificationFor(vtaDid, restBaseUrl, service.did, uv),
            });
          try {
            return await sign();
          } catch (err) {
            // As for a grant: the agent no longer holds this device's UV key
            // (the row replaced, a restore). Enrol the passkey's key again and
            // try once more; the refusal signed nothing.
            if (!("prfOutput" in uv) || !uvKeyNotHeld(err)) throw err;
            await enrolUvKeyAt(vtaDid, restBaseUrl, uv.prfOutput, true);
            return sign();
          }
        }),
      open: async (flowId) => {
        const res = (await chrome.runtime.sendMessage({
          type: RUNTIME_APPROVAL_UV_OPEN,
          flowId,
        } satisfies RuntimeApprovalUvOpenRequest)) as RuntimeApprovalUvOpenResponse | undefined;
        return res?.ok === true;
      },
    },
  });
  return signed as unknown as TrustTaskEnvelope;
}

// A step-up handed to the person by a `step-up` trigger link (VTI-LNK-125 –
// 131). The approver prompt and signature are the background's and
// `OFFSCREEN_STEP_UP_APPROVER`'s; this reads the step-up and sends the answer.
const stepUpFlows = new StepUpFlows({
  now: () => Date.now(),
  vta: (vtaDid, restBaseUrl) => ({
    listIdentities: () => listSelfIssued(vtaDid, restBaseUrl),
    signTask: (entryId, unsigned) => signTaskAsEntry(vtaDid, restBaseUrl, entryId, unsigned),
  }),
});

async function doStepUpFlow(req: OffscreenStepUpFlowRequest): Promise<OffscreenStepUpFlowResponse> {
  switch (req.op) {
    case "read":
      return { ok: true, result: await stepUpFlows.read(req.link, req.vtaDid, req.restBaseUrl, req.entryId) };
    case "answer":
      return { ok: true, result: await stepUpFlows.answer(req.flowId, req.statement) };
    case "end":
      stepUpFlows.end(req.flowId);
      return { ok: true, result: null };
  }
}

const signInFlows = new SignInFlows({
  now: () => Date.now(),
  // A ceiling the member grants; the community ends the session at the
  // earlier of this and its own limit (base design §7.6).
  grantLifetimeMs: 12 * 60 * 60 * 1000,
  vta: (vtaDid, restBaseUrl) => ({
    listIdentities: () => listSelfIssued(vtaDid, restBaseUrl),
    listPersonas: async () => {
      const { session, holder, service } = await getVtaSession(vtaDid, restBaseUrl);
      const dids = await didsList(session, { holder, service });
      return dids.flatMap((d) => (d.contextId ? [{ did: d.did, contextId: d.contextId }] : []));
    },
    // The legacy first-use prompt's entry, made the same way (`bindProfile`),
    // so `proxyLogin` at the same origin and this sign-in find the one entry.
    bindIdentity: async ({ origin, did, rpDid }) => {
      const bound = await bindProfile(
        {
          listDids: async () => {
            const { session, holder, service } = await getVtaSession(vtaDid, restBaseUrl);
            const dids = await didsList(session, { holder, service });
            return dids.flatMap((d) => (d.contextId ? [{ did: d.did, contextId: d.contextId }] : []));
          },
          deriveSigningKeyIds: (d) => deriveSigningKeyId(d),
          upsert: async (body) => {
            const { session, holder, service } = await getVtaSession(vtaDid, restBaseUrl);
            type Params = Parameters<typeof vaultUpsert>[1];
            const res = await vaultUpsert(session, { holder, service, ...body } as unknown as Params);
            return { entryId: res.entry.id };
          },
        },
        { origin, did, rpDid },
      );
      if (!bound.ok) throw new Error(bound.error);
      return { entryId: bound.entryId, label: profileLabelFor(origin) };
    },
    // A join request, signed as the persona the person chose: the community
    // takes the applicant from this signature.
    signTask: (entryId, unsigned) => signTaskAsEntry(vtaDid, restBaseUrl, entryId, unsigned),
    // Only the label changes: the entry is written back with its own id,
    // version, context, targets and kind, and no secret, so the VTA keeps the
    // one it holds.
    renameIdentity: async (entryId, label) => {
      const entry = (await listSelfIssued(vtaDid, restBaseUrl)).find((e) => e.id === entryId) as
        | (SignInVaultEntry & { contextId: string; version: number })
        | undefined;
      if (!entry) throw new Error("the record is no longer in your wallet");
      const { session, holder, service } = await getVtaSession(vtaDid, restBaseUrl);
      type Params = Parameters<typeof vaultUpsert>[1];
      await vaultUpsert(session, {
        holder,
        service,
        id: entry.id,
        expectedVersion: entry.version,
        contextId: entry.contextId,
        targets: entry.targets,
        label,
        secretKind: entry.secretKind,
      } as unknown as Params);
    },
    unbindIdentity: async (entryId) => {
      const { session, holder, service } = await getVtaSession(vtaDid, restBaseUrl);
      await vaultDelete(session, { holder, service, id: entryId, reason: "join request not taken" });
    },
    listHostingServers: async () => {
      const { session, holder, service } = await getVtaSession(vtaDid, restBaseUrl);
      const { servers } = await webvhServerList(session, { holder, service });
      return (servers ?? []).map((s) => ({ id: s.id, ...(s.label ? { label: s.label } : {}) }));
    },
    // A community's own identity: its own context, one DID. Read before
    // written, so a join retried after a failure reuses what the first
    // attempt made (R2.1) rather than minting a second DID.
    createCommunityIdentity: async ({ contextId, name, serverId }) => {
      const { session, holder, service } = await getVtaSession(vtaDid, restBaseUrl);
      const contexts = await contextsList(session, { holder, service });
      if (!contexts.some((c) => c.id === contextId)) {
        await contextsCreate(session, {
          holder,
          service,
          id: contextId,
          name,
          description: `Your identity at ${name}, set up when you asked to join it`,
        });
      }
      const [existing] = await didsList(session, { holder, service, contextId });
      if (existing) return { did: existing.did, contextId };
      // No method named: the agent's configured form (webvh or did:scid) is
      // the one a community should see. The DIDComm entry is how the community
      // reaches the member's agent, to deliver what it issues.
      const minted = await webvhDidCreate(session, {
        holder,
        service,
        contextId,
        serverId,
        setPrimary: true,
        addMediatorService: true,
        label: `Member of ${name}`,
      });
      return { did: minted.did, contextId };
    },
    ensureDevice: () => ensureDeviceEnrolment(vtaDid, restBaseUrl),
    signIdentify: (entryId, unsigned) =>
      asEnrolledDevice(vtaDid, restBaseUrl, async () => {
        const { session, holder, service } = await getVtaSession(vtaDid, restBaseUrl);
        return vaultSignIdentify(session, {
          holder,
          service,
          entryId,
          unsignedIdentify: unsigned as unknown as TrustTaskEnvelope,
        });
      }),
    signGrant: (entryId, unsigned, uv) =>
      asEnrolledDevice(vtaDid, restBaseUrl, async () => {
        const { session, holder, service } = await getVtaSession(vtaDid, restBaseUrl);
        // grant 0.5 (an identity at key level 2 or 3): signed for
        // `authentication` through `vault/sign-trust-task/0.4`, on item 7a's
        // user verification of exactly this envelope. grant 0.3: through
        // 0.2, with the `org.openvtc.uv-consent` decision.
        const sign =
          unsigned.type === OOB_OPERATIONAL_TYPES.grant
            ? async () => {
                const userVerification = uv
                  ? await userVerificationFor(vtaDid, restBaseUrl, service.did, uv)
                  : undefined;
                // Built once per approval: the payload and its idempotency key
                // travel together, so a resend after a lost reply is the same
                // request and returns the same signature.
                const request = signWithUserVerificationRequest({
                  entryId,
                  unsignedEnvelope: unsigned as unknown as TrustTaskEnvelope,
                  ...(userVerification ? { userVerification } : {}),
                });
                return vaultSignWithUserVerification(session, {
                  holder,
                  service,
                  request,
                  what: "auth/oob/grant/0.5",
                });
              }
            : async () => {
                const consent = uv ? await uvConsentFor(vtaDid, restBaseUrl, service.did, uv) : undefined;
                return vaultSignGrant(session, {
                  holder,
                  service,
                  entryId,
                  unsignedGrant: unsigned as unknown as TrustTaskEnvelope,
                  ...(consent ? { consent } : {}),
                });
              };
        try {
          return await sign();
        } catch (err) {
          // The VTA holds no UV key for this device after all (an
          // administrator replaced the row, a restore): enrol it again, with
          // the key already in hand, and try once more. The refusal did not
          // spend the grant. Only the passkey's key is in hand: a PIN or a
          // phone is set up again by the person.
          if (!uv || !("prfOutput" in uv) || !uvKeyNotHeld(err)) throw err;
          await enrolUvKeyAt(vtaDid, restBaseUrl, uv.prfOutput, true);
          return sign();
        }
      }),
    enrolUvKey: (prfOutput) => enrolUvKeyAt(vtaDid, restBaseUrl, prfOutput),
    // This browser's record, or — when its storage was cleared — what the
    // agent says it holds.
    uvMethod: async () => (await uvEnrolmentOrRecovered(signInUvDeps(), vtaDid, restBaseUrl))?.kind,
    enrolUvMethod: async (choice) => {
      if (choice.kind === "vtaPin") return (await enrolPin(signInUvDeps(), vtaDid, restBaseUrl, choice.pin)).key;
      await enrolPhone(signInUvDeps(), vtaDid, restBaseUrl, choice.approver);
    },
    uvApprovers: () => uvApproversAt(signInUvDeps(), vtaDid, restBaseUrl),
  }),
});

/**
 * What verifies the person for one approval, by kind: the device's UV key
 * unsealed with this approval's PRF output for this one signature; the PIN's
 * proof beside a decision by this device; or the phone, asked by the agent.
 * The same for a sign-in grant and a key authorization.
 */
async function uvConsentFor(
  vtaDid: string,
  restBaseUrl: string | undefined,
  serviceDid: string,
  uv: SignInUv,
): Promise<UvConsent> {
  if ("prfOutput" in uv) {
    const uvKey = (await signInUvKey(new IndexedDBKVStore(), { vtaDid, prfOutput: uv.prfOutput })).signing;
    return { decision: await buildUvConsentDecision({ uvKey, vtaDid: serviceDid, payloadDigest: uv.payloadDigest }) };
  }
  if ("pin" in uv) return pinConsent(signInUvDeps(), vtaDid, restBaseUrl, serviceDid, uv.pin, uv.payloadDigest, uv.pinKey);
  return { remote: true };
}

/**
 * Whether the agent refused a passkey approval because it does not hold this
 * device's UV key as the one that signed: `oobNoUvKey` on the 0.2 path, and on
 * 0.4 a `userVerificationInvalid` with no `attemptsRemaining` (a wrong PIN
 * carries a count; a decision by a UV key the agent no longer holds — the row
 * replaced, a restore — does not). Either way the refusal spent nothing, and
 * the PRF output in hand can enrol the key again; replacing a key the agent
 * does hold still needs that key's approval, which the agent enforces.
 */
function uvKeyNotHeld(err: unknown): boolean {
  if (vaultOobRefusal(err) === OOB_NO_UV_KEY) return true;
  const refusal = vaultSignRefusal(err);
  return refusal?.reason === UV_REFUSAL_INVALID && refusal.attemptsRemaining === undefined;
}

/**
 * Item 7a form 1 for one approval at `vault/sign-trust-task/0.4`: a
 * `task-consent/decision/0.3` over the envelope's digest, signed by the
 * device's UV key unsealed with this approval's PRF output (no evidence), or
 * by this device with the PIN's `pin` evidence. A remote approval (form 2) is
 * not served by the agent yet; the sign-in flow never asks for one here.
 */
async function userVerificationFor(
  vtaDid: string,
  restBaseUrl: string | undefined,
  serviceDid: string,
  uv: SignInUv,
): Promise<TrustTaskEnvelope> {
  if ("prfOutput" in uv) {
    const uvKey = (await signInUvKey(new IndexedDBKVStore(), { vtaDid, prfOutput: uv.prfOutput })).signing;
    return buildUserVerificationDecision({ signer: uvKey, vtaDid: serviceDid, payloadDigest: uv.payloadDigest });
  }
  if ("pin" in uv) {
    return pinUserVerification(signInUvDeps(), vtaDid, restBaseUrl, serviceDid, uv.pin, uv.payloadDigest, uv.pinKey);
  }
  throw new Error("this approval needs this browser's passkey or a PIN: the agent takes no remote approval for it yet");
}

/** The vault entry whose principal is `asDid`: the identity a page asked the
 *  wallet to sign as. Read to the end — the identity may sit on any page. */
async function vaultEntryFor(
  vtaDid: string,
  restBaseUrl: string | undefined,
  asDid: string,
  recipient: string,
): Promise<string> {
  const vta = await getVtaSession(vtaDid, restBaseUrl);
  const entries = await collectPages("vault/list", async (cursor) => {
    const page = await vaultList(vta.session, {
      holder: vta.holder,
      service: vta.service,
      ...(cursor ? { filter: { cursor } } : {}),
    });
    return {
      items: page.entries,
      ...(page.nextCursor !== undefined ? { nextCursor: page.nextCursor } : {}),
    };
  });
  const signer = chooseTrustTaskSigner(asDid, vta.holder.did, entries, recipient);
  if (signer.kind !== "vault") throw new SignAsUnavailableError(`cannot sign as ${asDid}`);
  return signer.entryId;
}

// A community console asking the member's identity to authorize a key it holds
// (`auth/signing-key/authorize`). The agent signs one only with this device's
// UV decision over its digest, so it is approved in the sign-in window like a
// grant; the background holds the page's document and relays the steps.
const keyAuthorizationFlows = new KeyAuthorizationFlows({
  vta: (vtaDid, restBaseUrl) => ({
    entryFor: (asDid, recipient) => vaultEntryFor(vtaDid, restBaseUrl, asDid, recipient),
    signKeyAuthorization: (entryId, unsigned, uv) =>
      asEnrolledDevice(vtaDid, restBaseUrl, async () => {
        const { session, holder, service } = await getVtaSession(vtaDid, restBaseUrl);
        const sign = async () =>
          vaultSignKeyAuthorization(session, {
            holder,
            service,
            entryId,
            unsignedAuthorization: unsigned as unknown as TrustTaskEnvelope,
            consent: await uvConsentFor(vtaDid, restBaseUrl, service.did, uv),
          });
        try {
          return await sign();
        } catch (err) {
          // As for a grant: the agent lost this device's UV key; enrol the
          // passkey's key again and try once more. Nothing was signed.
          if (!("prfOutput" in uv) || vaultOobRefusal(err) !== OOB_NO_UV_KEY) throw err;
          await enrolUvKeyAt(vtaDid, restBaseUrl, uv.prfOutput, true);
          return sign();
        }
      }),
    uvMethod: async () => (await uvEnrolmentOrRecovered(signInUvDeps(), vtaDid, restBaseUrl))?.kind,
    enrolUvKey: (prfOutput) => enrolUvKeyAt(vtaDid, restBaseUrl, prfOutput),
    enrolUvMethod: async (choice) => {
      if (choice.kind === "vtaPin") return (await enrolPin(signInUvDeps(), vtaDid, restBaseUrl, choice.pin)).key;
      await enrolPhone(signInUvDeps(), vtaDid, restBaseUrl, choice.approver);
    },
    uvApprovers: () => uvApproversAt(signInUvDeps(), vtaDid, restBaseUrl),
  }),
});

// ─── This browser as one of the member's devices ───
//
// Every wallet install is a device of its own at each agent it is onboarded
// to: its own holder DID (minted for it at onboarding), so its own ACL entry,
// and on that entry its own `device/register` binding — its own
// `consumerKind`, display name, transport key and UV key. A second browser
// profile, or a phone, registers under its own DID and disturbs nothing here.
//
// The VTA signs a wallet sign-in document only for an enrolled device, so the
// wallet registers itself early: after onboarding, when an agent's inbox comes
// up (which is how an install from before this existed enrols on upgrade,
// without being onboarded again), and before a sign-in. The UV key stays
// lazy — it is minted and enrolled at the first approval, when the passkey
// ceremony that unseals it runs anyway. A record per agent remembers
// which holder was enrolled, so this is one heartbeat per holder, not one per
// call; onboarding again mints a new holder, which enrols afresh.

const DEVICE_ENROLMENT_PREFIX = "pnm/device-enrolment/";

interface DeviceEnrolmentRecord {
  /** The holder registered as this device at that agent. */
  holderDid: string;
  /** Epoch ms. */
  at: number;
}

function deviceEnrolmentKey(vtaDid: string): string {
  return DEVICE_ENROLMENT_PREFIX + vtaDid;
}

/** The UV-method module's view of this document (`sign-in-uv.ts`). */
function signInUvDeps(): SignInUvDeps {
  return {
    store: new IndexedDBKVStore(),
    holder: async (vtaDid) => {
      const { identity, signing } = await loadHolder(vtaDid);
      return { did: identity.did, signing };
    },
    session: async (vtaDid, restBaseUrl) => {
      const { session, holder, service } = await getVtaSession(vtaDid, restBaseUrl);
      return { sender: session, holder, service };
    },
    displayName: () => describeThisDevice().displayName,
    // A heartbeat that took, or the register it fell back to: either way the
    // device is enrolled now.
    enrolled: async (vtaDid, holderDid, at) => {
      await new IndexedDBKVStore().put(deviceEnrolmentKey(vtaDid), { holderDid, at } satisfies DeviceEnrolmentRecord);
    },
  };
}

/** In flight per agent, so a sign-in racing an inbox start registers once. */
const deviceEnrolments = new Map<string, Promise<void>>();

/**
 * Register this browser as a device at `vtaDid` unless this holder already is
 * one there. `force` skips the record — for when the VTA says otherwise.
 */
async function ensureDeviceEnrolment(vtaDid: string, restBaseUrl?: string, force = false): Promise<void> {
  const inflight = deviceEnrolments.get(vtaDid);
  if (inflight) {
    if (!force) return inflight;
    await inflight.catch(() => undefined);
  }
  const run = (async () => {
    const store = new IndexedDBKVStore();
    const key = deviceEnrolmentKey(vtaDid);
    if (!force) {
      const rec = await store.get<DeviceEnrolmentRecord>(key);
      const { identity } = await loadHolder(vtaDid);
      if (rec?.holderDid === identity.did) return;
    }
    const { session, holder, service } = await getVtaSession(vtaDid, restBaseUrl);
    const me = describeThisDevice();
    const outcome = await ensureDeviceRegistered(session, {
      holder,
      service,
      consumerKind: { kind: "companion", formFactor: "browser" },
      displayName: me.displayName,
      ...(me.platform ? { platform: me.platform } : {}),
    });
    await store.put(key, { holderDid: holder.did, at: Date.now() } satisfies DeviceEnrolmentRecord);
    if (outcome === "registered") console.info("[pnm device] registered with", vtaDid, "as", me.displayName);
  })().finally(() => deviceEnrolments.delete(vtaDid));
  deviceEnrolments.set(vtaDid, run);
  return run;
}

/**
 * Make sure `vtaDid` holds this browser's UV key: unseal it with `prfOutput`
 * (minting it, the first time) and enrol it over the device's own session
 * unless the record says that agent already holds it for this holder. `force`
 * skips the record — for when the VTA says otherwise.
 */
async function enrolUvKeyAt(
  vtaDid: string,
  restBaseUrl: string | undefined,
  prfOutput: Uint8Array,
  force = false,
): Promise<void> {
  const store = new IndexedDBKVStore();
  let signing: SigningIdentity;
  try {
    ({ signing } = await signInUvKey(store, { vtaDid, prfOutput }));
  } catch (e) {
    // Sealed under another passkey output — a passkey re-created, or a key
    // sealed before the sign-in domain had its own salt (#479). No gesture
    // will ever open it, so it is no key: a new one is minted under this
    // ceremony's output and enrolled below, as a first approval would. This
    // runs only inside an approval whose passkey ceremony just succeeded.
    if (!isSignInUvKeyUnopenable(e)) throw e;
    await forgetSignInUvKey(store, vtaDid);
    ({ signing } = await signInUvKey(store, { vtaDid, prfOutput }));
    force = true;
  }
  const { identity } = await loadHolder(vtaDid);
  const rec = await store.get<UvEnrolledRecord>(uvEnrolledKey(vtaDid));
  if (!force && rec?.kind === "prfSealedKey" && rec.holderDid === identity.did && rec.uvDid === signing.did) return;
  // Replacing a UV key the agent holds needs that key's approval. The key
  // just opened signs it: when it is the one the agent holds (a record lost,
  // a forced re-enrol) that is the approval, and when the agent holds none
  // the agent ignores it. A key minted because the old one could not be
  // opened is not the agent's key, so the agent refuses its decision — the
  // old key is gone, and only disabling and re-registering this browser
  // replaces it.
  let holderDid: string;
  try {
    holderDid = await enrolWithApproval(signInUvDeps(), vtaDid, restBaseUrl, prfSealedUvKeyEnrolment(signing.did), {
      uvKey: signing,
    });
  } catch (e) {
    if (deviceUvRefusal(e)?.code === DEVICE_UV_KEY_CHANGE_PROOF_INVALID) {
      throw new UvKeyChangeUnavailableError("prfSealedKey");
    }
    throw e;
  }
  await recordPrfEnrolment(signInUvDeps(), vtaDid, holderDid, signing.did);
}

// ─── Sign-in approval settings (options page) ───

function agentView(vtaDid: string, rec: UvEnrolledRecord | undefined): UvSettingsAgent {
  return {
    vtaDid,
    ...(rec ? { method: rec.kind } : {}),
    ...(rec?.approver ? { approver: rec.approver } : {}),
  };
}

async function doUvSettings(req: OffscreenUvSettingsRequest): Promise<RuntimeUvSettingsResponse> {
  const deps = signInUvDeps();
  if (req.op === "status") {
    const agents: UvSettingsAgent[] = [];
    for (const a of req.agents) {
      // With no record here, the agent's own account of the device fills
      // it in. An agent that cannot be asked (a locked wallet, unreachable)
      // shows as not set up rather than failing the whole list.
      const rec = await uvEnrolmentOrRecovered(deps, a.vtaDid, a.restBaseUrl).catch(() => undefined);
      agents.push(agentView(a.vtaDid, rec));
    }
    return { ok: true, result: { op: "status", agents } };
  }
  const agent = req.agents.find((a) => a.vtaDid === req.vtaDid);
  if (!agent) return { ok: false, error: "This wallet isn't connected to that agent." };
  switch (req.op) {
    case "approvers":
      return { ok: true, result: { op: "approvers", approvers: await uvApproversAt(deps, agent.vtaDid, agent.restBaseUrl) } };
    case "use-pin": {
      const uvKey = await currentPasskeyUvKey(agent.vtaDid, req.prfOutputB64u);
      const { record: rec, key } = await enrolPin(deps, agent.vtaDid, agent.restBaseUrl, req.newPin, req.currentPin, uvKey);
      key.fill(0);
      return { ok: true, result: { op: "use-pin", agent: agentView(agent.vtaDid, rec) } };
    }
    case "use-phone": {
      const uvKey = await currentPasskeyUvKey(agent.vtaDid, req.prfOutputB64u);
      const rec = await enrolPhone(deps, agent.vtaDid, agent.restBaseUrl, req.approver, req.currentPin, uvKey);
      return { ok: true, result: { op: "use-phone", agent: agentView(agent.vtaDid, rec) } };
    }
    case "remote-change-start": {
      const target =
        req.to === "vtaPin" ? { to: "vtaPin" as const, newPin: req.newPin } : { to: "remoteApprover" as const, approver: req.approver };
      return remoteChangeResponse(agent.vtaDid, await startRemoteChange(deps, agent.vtaDid, agent.restBaseUrl, target));
    }
    case "remote-change-poll":
      return remoteChangeResponse(agent.vtaDid, await pollRemoteChange(deps, agent.vtaDid, agent.restBaseUrl));
    case "remote-change-cancel":
      cancelRemoteChange(agent.vtaDid);
      return { ok: true, result: { op: "remote-change-cancelled" } };
  }
}

/** A match code is shown to the person, and only ever as text; anything
 *  that does not look like one is dropped rather than shown. */
const MATCH_CODE = /^[0-9A-Za-z -]{1,16}$/;

function remoteChangeResponse(vtaDid: string, step: RemoteChangeStep): RuntimeUvSettingsResponse {
  if (step.state === "done") return { ok: true, result: { op: "remote-change-done", agent: agentView(vtaDid, step.record) } };
  return {
    ok: true,
    result: {
      op: "remote-change-pending",
      ...(step.matchCode !== undefined && MATCH_CODE.test(step.matchCode) ? { matchCode: step.matchCode } : {}),
      ...(step.expiresAt !== undefined ? { expiresAt: step.expiresAt * 1000 } : {}),
    },
  };
}

/**
 * The passkey-sealed UV key, opened with the PRF output of the ceremony the
 * settings page ran for this change: the current key's approval of replacing
 * it. Never mints one — a key this output cannot open is not the agent's key,
 * so nothing here can approve the change.
 */
async function currentPasskeyUvKey(vtaDid: string, prfOutputB64u: string | undefined): Promise<SigningIdentity | undefined> {
  if (!prfOutputB64u) return undefined;
  const store = new IndexedDBKVStore();
  if (!(await signInUvKeyDid(store, vtaDid))) throw new UvKeyChangeUnavailableError("prfSealedKey");
  try {
    return (await signInUvKey(store, { vtaDid, prfOutput: base64urlToBytes(prfOutputB64u) })).signing;
  } catch (e) {
    if (isSignInUvKeyUnopenable(e)) throw new UvKeyChangeUnavailableError("prfSealedKey");
    throw e;
  }
}

/** A refused change, with the agent's code and what it said beside it. */
function uvSettingsFailure(e: unknown): RuntimeUvSettingsResponse {
  const refusal = deviceUvRefusal(e);
  const error = e instanceof Error ? e.message : String(e);
  if (!refusal) {
    const code = (e as { code?: unknown })?.code;
    return { ok: false, error, ...(typeof code === "string" && code.startsWith("sign-in/") ? { code } : {}) };
  }
  return {
    ok: false,
    error,
    code: refusal.code,
    ...(refusal.attemptsRemaining !== undefined ? { attemptsRemaining: refusal.attemptsRemaining } : {}),
    ...(refusal.lockedUntil !== undefined ? { lockedUntil: refusal.lockedUntil * 1000 } : {}),
  };
}

/** Best effort, for the paths where enrolment is a convenience rather than
 *  the gate: a locked wallet or an unreachable agent is retried next time. */
function enrolDeviceInBackground(vtaDid: string, restBaseUrl?: string): void {
  void ensureDeviceEnrolment(vtaDid, restBaseUrl).catch((err) =>
    console.warn("[pnm device] could not register this browser with", vtaDid, err),
  );
}

/**
 * Run a sign-in signature as an enrolled device: if the VTA answers
 * `oobNotEnrolledDevice` — its binding is not there, whatever the record says
 * — register once and try once more. Any other refusal, and a second
 * `oobNotEnrolledDevice`, is the caller's to show.
 */
async function asEnrolledDevice<T>(vtaDid: string, restBaseUrl: string | undefined, op: () => Promise<T>): Promise<T> {
  try {
    return await op();
  } catch (err) {
    if (vaultOobRefusal(err) !== OOB_NOT_ENROLLED_DEVICE) throw err;
  }
  await ensureDeviceEnrolment(vtaDid, restBaseUrl, true);
  return op();
}

/** The wallet holder's session for `vtaDid`, over the warm mediator pool. */
async function getVtaSession(
  vtaDid: string,
  restBaseUrl?: string,
): Promise<VtaSessionHandle> {
  const { identity: holder, signing } = await loadHolder(vtaDid);
  return buildVtaSession(
    vtaDid,
    { holder, signing },
    (mediatorDid) => {
      reachedMediatorDids.add(mediatorDid);
      return getWarmSession(mediatorDid, vtaDid);
    },
    { ...(restBaseUrl ? { restBaseUrl } : {}) },
  );
}

// Vault — list. Runs vault/list/0.4 over the VTA's preferred transport
// (DIDComm > REST). The holder's X25519 is the authcrypt sender / envelope
// issuer.
/**
 * Relay a page-proposed task to the VTA.
 *
 * The page's `type` and `payload` go in; the envelope is minted here — issuer,
 * recipient, id, timestamp — and the browser-attested origin is stamped inside
 * the payload, so it is covered by the digest the approver will be shown.
 *
 * The VTA's reply is returned **whatever it says**. A `requireConsent` rejection
 * is a result, not a failure: it carries the VTA-signed consent requests an
 * approver must render and the digest the page must display for the cross-device
 * match. Collapsing it into a thrown error would throw away the informed-consent
 * flow at the last hop, which is the one place nobody would look for it.
 */
async function doRequestTask(req: OffscreenRequestTaskRequest) {
  // Key material is refused here, beside the key that would sign the request,
  // whoever asked: a page, the console, or anything that reached this listener.
  // The CI greps cannot see a type string that arrives at run time.
  const material = offscreenTaskRefusal(req.params.type);
  if (material) throw new Error(material);
  const { session, holder, service, didcommConn } = await getVtaSession(
    req.vtaDid,
    req.restBaseUrl,
  );
  const outcome = await requestTask<Record<string, unknown>>(session, {
    type: req.params.type,
    payload: req.params.payload,
    holderDid: holder.did,
    vtaDid: req.vtaDid,
    // Spread rather than passing `undefined`: `requestTask` stamps
    // `payload.ext` only when an origin is present, and the management console
    // deliberately supplies none. See `OffscreenRequestTaskRequest.origin`.
    ...(req.origin ? { origin: req.origin } : {}),
  });
  // Same-browser approver: if this VTA has a local approver identity, surface
  // the ceremony right here on the rejection and relay the signed decision over
  // the worker's own session — no pre-armed approver mediator inbox required.
  //
  // Fire it concurrently rather than awaiting: the caller (the requesting page)
  // gets the ConsentRequired outcome promptly — it renders the match code and
  // the re-submit that consumes the grant — while the approver ceremony pops
  // alongside it. A relay failure must never change what the caller sees, so it
  // is best-effort and its errors are swallowed.
  if (outcome.kind === "consentRequired" && didcommConn) {
    void maybeRelayConsentLocally(req.vtaDid, holder, service, didcommConn, outcome).catch(
      (e) => console.error("[pnm consent relay] failed:", e),
    );
  }
  return outcome;
}

// Digests currently being prompted, so a request that arrives both by local
// relay and (if the operator also armed it) the approver mediator inbox does
// not open two popups for the same change.
const activeConsentDigests = new Set<string>();

// ── Decisions awaiting the executor's answer ─────────────────────────────────
//
// Keyed by the decision document's id, which is the `thid` the executor answers
// on. Sending a decision is not the end of the ceremony: the executor replies
// accepted-or-refused, and a refusal means a human agreed to a change that then
// did not happen. Without this the reply had nothing to match against and was
// dropped unread, so an approval the VTA rejected was indistinguishable here
// from one that worked.
//
// In-memory and best-effort by design. It exists to *explain* an outcome, never
// to decide one — the executor's grant is the authority, and nothing here is
// consulted for anything. So an MV3 teardown losing the map costs a good log
// line, not correctness; persisting it would buy nothing and add a write to the
// consent hot path. Bounded, because unbounded is how a long-lived offscreen
// document leaks.
const MAX_AWAITING_DECISIONS = 64;
interface AwaitingDecision {
  /** The executor the decision was sent to — the only party whose answer is
   *  believed (see `parseTaskConsentOutcome`). */
  executorDid: string;
  payloadDigest: string;
  decision: "approve" | "deny";
  taskType: string;
  sentAt: number;
}
const awaitingDecisions = new Map<string, AwaitingDecision>();

function recordDecisionSent(id: string, entry: AwaitingDecision): void {
  if (awaitingDecisions.size >= MAX_AWAITING_DECISIONS) {
    // Oldest-first: `Map` preserves insertion order, and the executor answers
    // in seconds, so anything at the head is long past being answered.
    const oldest = awaitingDecisions.keys().next();
    if (!oldest.done) awaitingDecisions.delete(oldest.value);
  }
  awaitingDecisions.set(id, entry);
}

/** Tell the human their approval did not take. A refusal is the one inbound
 *  event that contradicts something they were just shown and agreed to, so it
 *  gets a notification rather than a console line they will never read. */
function notifyApprovalRefused(summary: string): void {
  notifyUser("Approval was not accepted", summary);
}

/** Raise a browser notification. An offscreen document gets `chrome.runtime`
 *  and no other extension API, so `chrome.notifications` is undefined here and
 *  the background raises it. Notifications are a courtesy on top of the log,
 *  never the record of what happened: a failure to raise one is logged and
 *  must not take the caller down. */
function notifyUser(title: string, message: string): void {
  chrome.runtime
    .sendMessage({ type: RUNTIME_NOTIFY, title, message } satisfies RuntimeNotifyRequest)
    .catch((e: unknown) => console.warn("[pnm] could not raise a notification:", title, e));
}

/**
 * Handle the executor's answer to a decision this device sent.
 *
 * Returns `true` when the message was such an answer (and is now dealt with),
 * so the caller stops treating it as anything else.
 */
async function handleTaskConsentOutcome(
  vtaDid: string,
  message: Record<string, unknown>,
  senderDid: string,
): Promise<boolean> {
  // The decision this answers, when we still remember sending it. Absent after
  // an MV3 teardown, or if the executor answered something we never sent — the
  // outcome is then believed only from this session's own VTA, and reported
  // without the local detail.
  const thid = taskConsentOutcomeThread(message);
  const sent = thid ? awaitingDecisions.get(thid) : undefined;
  // Only the executor the decision went to may answer it, as authenticated by
  // the transport — not whoever the message's `from` names.
  const outcome = await parseTaskConsentOutcome(message, {
    senderDid,
    expectedExecutorDid: sent?.executorDid ?? vtaDid,
  });
  if (!outcome) return false;
  if (outcome.thid) awaitingDecisions.delete(outcome.thid);
  const what = sent
    ? `${sent.decision} of ${sent.taskType} (digest ${sent.payloadDigest.slice(0, 12)}…)`
    : `a decision this device sent (thid ${outcome.thid ?? "unknown"})`;

  if (outcome.accepted) {
    console.info(
      `[pnm inbound] task-consent decision accepted: ${outcome.status} — ${what}`,
      outcome.approvals !== undefined
        ? `approvals=${outcome.approvals}${outcome.needed !== undefined ? `/${outcome.needed}` : ""}`
        : "",
    );
    return true;
  }

  console.error(
    `[pnm inbound] task-consent decision REFUSED by the executor: ${what} — ` +
      `code=${outcome.code} retryable=${outcome.retryable} ${outcome.message ?? ""}`,
    outcome.details ?? "",
  );
  notifyApprovalRefused(
    sent
      ? `The VTA refused your approval (${outcome.code}). The change has NOT been made.`
      : `The VTA refused an approval from this device (${outcome.code}).`,
  );
  return true;
}

// ─── Enrolled executors ───
//
// Every approval request this wallet renders must be a Trust-Task document
// signed by an executor the wallet is *enrolled with* — proof verification
// alone only says who signed, not that the signer is entitled to ask this
// device's human anything. The enrolled set is:
//
//   - the onboarded VTA DIDs (threaded in via OFFSCREEN_START_INBOUND — the
//     same connection-store source the per-session vtaDid comes from);
//   - the operator-configured default step-up VTA (settings), when set;
//   - any operator-enrolled executor DIDs from settings — this is how a
//     did:webvh DID-hosting control plane (which signs task-consent requests
//     and step-up approve-requests) gets enrolled.
//
// The wallet stores no delegated-consent grants of its own that could name
// executor DIDs (grants live VTA-side), so operator config is the source for
// non-VTA executors. Unknown signer → reject("untrusted_issuer"), log, and
// never prompt.
let knownVtaDids: string[] = [];

// ─── DID resolution through the active agent (SEC-4045) ───
//
// A host-named DID (did:webvh / did:webs / did:web) is resolved by the active
// agent over `vta/dids/resolve/0.1`, under its public-hosts-only egress
// policy, so this document never contacts the DID's host. That is what closes
// the DNS-rebinding residual on Chrome, where the extension has no DNS API and
// `egress-guard.ts` can only judge the host's text.
//
// The agent is the one background threads in (OFFSCREEN_START_INBOUND's
// `activeVta`, and each OFFSCREEN_VERIFY_DID's `vta`): this document has no
// chrome.storage. With no agent, a locked wallet (opening the session throws),
// or an agent that predates the task, `did/remote-resolver.ts` falls back to
// the guarded local resolver — on Chrome that path still has the residual,
// and the README says so.
let resolverVta: DidResolverVta | null = null;

function setResolverVta(
  vta: { vtaDid?: unknown; restBaseUrl?: unknown; mediatorDids?: unknown } | null | undefined,
): void {
  if (vta === undefined) return;
  const mediatorDids = Array.isArray(vta?.mediatorDids)
    ? vta.mediatorDids.filter((d): d is string => typeof d === "string" && d.length > 0)
    : [];
  resolverVta =
    vta && typeof vta.vtaDid === "string" && vta.vtaDid
      ? {
          vtaDid: vta.vtaDid,
          ...(typeof vta.restBaseUrl === "string" && vta.restBaseUrl ? { restBaseUrl: vta.restBaseUrl } : {}),
          ...(mediatorDids.length ? { mediatorDids } : {}),
        }
      : null;
}

// What the agent is never asked to resolve (SEC-4254): its own DID — the
// document that verifies it, its replies and its proofs — every other agent
// this wallet onboarded, and every mediator an agent is reached through (the
// connection record's, and each one a session actually dialed). Resolving
// those at the agent would let it vouch for itself, or need the connection the
// document describes. They resolve locally behind the host guard instead.
const reachedMediatorDids = new Set<string>();

function didsResolvedLocally(): string[] {
  const vta = resolverVta;
  return [
    ...(vta ? [vta.vtaDid, ...(vta.mediatorDids ?? [])] : []),
    ...knownVtaDids,
    ...reachedMediatorDids,
  ];
}

// Every DID resolved to reach an agent (`didcomm`'s resolveKeyAgreement,
// resolveVtaServices, resolveMediatorEndpoint, the mediator handshake) goes
// through the egress guard first, with the DNS check where the platform has
// one. Those never go through the agent. A development build skips it for the
// same reason `walletNetPolicy` admits private hosts there: a local VTA and
// mediator. Every packaged build gets the guard, with no opt-out.
if (!isDevBuild()) setLocalDidGuard(guardDidHost);

setRemoteDidResolver(
  vtaDidResolver(async () => {
    const vta = resolverVta;
    if (!vta) return null;
    const { session, holder, service } = await getVtaSession(vta.vtaDid, vta.restBaseUrl);
    return { sender: session, holder, service, localOnly: didsResolvedLocally() };
  }),
  { localOnly: didsResolvedLocally },
);

/** The enrolled-executor set, always including `vtaDid` when given. */
async function enrolledExecutorDids(vtaDid?: string): Promise<string[]> {
  const settings = await getSettings();
  const set = new Set<string>([
    ...(vtaDid ? [vtaDid] : []),
    ...knownVtaDids,
    ...(settings.defaultStepUpVtaDid ? [settings.defaultStepUpVtaDid] : []),
    ...(settings.enrolledExecutorDids ?? []),
  ]);
  return [...set];
}

/**
 * Hand a `requireConsent` rejection to a co-located approver identity.
 *
 * The worker's rejection already carries the VTA-signed `consentRequests`, so
 * the whole ceremony can happen in this browser: verify the request came from
 * this VTA, open the biometric-gated approver popup, and — on approval — sign a
 * `task-consent/decision` with the approver key the per-decision biometric just
 * released, then forward it over the worker's session. The VTA takes the
 * approver's authority from the decision's Data-Integrity proof, not from the
 * channel that carried it, so transporting on the worker's enrolled session is
 * sound (see `task_consent.rs`, which ignores the transport identity).
 */
async function maybeRelayConsentLocally(
  vtaDid: string,
  holder: Identity,
  vta: Awaited<ReturnType<typeof resolveKeyAgreement>>,
  conn: MediatorConnection,
  outcome: Extract<
    Awaited<ReturnType<typeof requestTask<Record<string, unknown>>>>,
    { kind: "consentRequired" }
  >,
): Promise<void> {
  const store = new IndexedDBKVStore();
  const myApproverDid = await approverDid(store, vtaDid);
  if (!myApproverDid) return; // No local approver — this is the separate-device flow.

  // The VTA mints one signed request per approver, addressed by `recipient`.
  // Take the one addressed to us; anything else is for another device.
  const raw = outcome.consentRequests.find(
    (r) => (r as { recipient?: unknown } | null)?.recipient === myApproverDid,
  );
  if (!raw) return;

  if (activeConsentDigests.has(outcome.payloadDigest)) return;

  // Verify it is genuinely from an enrolled executor before showing a human
  // anything — the same gate the mediator-push path applies in
  // `parseTaskConsentRequest`. (On this path the signer is expected to be the
  // VTA the rejection came from; the enrolled set always contains it.)
  const parsed = await parseTaskConsentRequest(
    {
      type: TRUST_TASK_ENVELOPE_TYPE,
      body: raw,
      id: (raw as { id?: unknown }).id,
    } as Record<string, unknown>,
    { enrolledExecutorDids: await enrolledExecutorDids(vtaDid), holderDid: myApproverDid },
  );
  if (!parsed.ok) {
    console.warn(
      "[pnm consent relay] consent request did not verify:",
      parsed.reason,
      parsed.detail ?? "",
    );
    return;
  }

  activeConsentDigests.add(outcome.payloadDigest);
  // Open a port to the background BEFORE asking, and hold it for the whole
  // interaction. `chrome.runtime.sendMessage` from an offscreen document does
  // not dependably start a terminated MV3 service worker — the send resolves
  // nowhere, nothing throws, and this await hangs forever. That is how a
  // verified, de-duplicated, mediator-acked consent request went missing with
  // no prompt and no error, while the same message sent by hand from this
  // console (worker already awake) prompted correctly.
  //
  // `connect` does start the worker, and an open port keeps it alive — which
  // also covers the decision itself: the prompt awaits a human, far past the
  // ~30s idle teardown that would otherwise discard the resolver held in the
  // worker's memory.
  //
  // Disconnected in `finally` so an answered, denied or failed prompt does not
  // leave the worker pinned awake.
  const keepAlive = chrome.runtime.connect({ name: CONSENT_KEEPALIVE_PORT });
  try {
    const result = (await chrome.runtime.sendMessage({
      type: RUNTIME_TASK_CONSENT,
      request: parsed.parsed.request,
      approver: true,
    })) as { approved?: boolean; prfOutputB64u?: string } | undefined;

    if (result?.approved !== true) {
      console.info("[pnm consent relay] approver declined; pending will lapse on its TTL");
      return;
    }
    if (!result.prfOutputB64u) {
      // An approval with no PRF output can't be signed. The popup always returns
      // it on approve, so this only happens if the message was malformed.
      console.warn("[pnm consent relay] approval carried no PRF output; not signing");
      return;
    }

    // The per-decision biometric released the approver key for exactly this
    // signature; load its signing identity and immediately let it fall out of
    // scope — never held, never pooled.
    const approver = await loadApproverIdentity(store, {
      vtaDid,
      secretWrap: new ApproverPrfSecretWrap(base64url.decode(result.prfOutputB64u)),
    });
    if (!approver) {
      console.warn("[pnm consent relay] approver identity vanished before signing");
      return;
    }

    const outer = await buildTaskConsentDecision({
      holder, // worker identity — carries the forward over its mediator session
      // Sent AS the approver. The VTA acts on the decision only when its
      // proven signer is the DIDComm sender (VTI #1739); authcrypting it as
      // the worker would be refused as `identityMismatch`.
      sender: approver.identity,
      signing: approver.signing, // approver — the authority the VTA reads from the proof
      vta,
      mediator: conn.mediator,
      decision: "approve",
      challenge: parsed.parsed.request.challenge,
      payloadDigest: parsed.parsed.request.payloadDigest,
      thid: parsed.parsed.thid,
    });
    conn.send(outer.packed);
    recordDecisionSent(outer.id, {
      executorDid: vtaDid,
      payloadDigest: parsed.parsed.request.payloadDigest,
      decision: "approve",
      taskType: parsed.parsed.request.taskType,
      sentAt: Date.now(),
    });
    console.info(
      "[pnm consent relay] decision relayed over the worker session; awaiting the",
      "executor's answer on thid",
      outer.id,
    );
  } finally {
    keepAlive.disconnect();
    activeConsentDigests.delete(outcome.payloadDigest);
  }
}

async function doVaultList(req: OffscreenVaultListRequest) {
  const { session, holder, service } = await getVtaSession(req.vtaDid, req.restBaseUrl);
  // The bridge protocol intentionally types filter loosely (string secretKind)
  // so it doesn't have to import @openvtc/pnm-core's narrowed enums. Cast at this
  // wire boundary — the values that flow through are sanity-checked by the
  // canonical schema validator on the VTA side anyway.
  type ListParams = Parameters<typeof vaultList>[1];
  const response = await vaultList(session, {
    holder,
    service,
    ...(req.filter ? { filter: req.filter as NonNullable<ListParams["filter"]> } : {}),
  });
  // One page; 0.4 says "more" only by carrying a `nextCursor`.
  return {
    entries: response.entries,
    truncated: response.nextCursor !== undefined,
  };
}

// Vault — upsert. Sealed-secret packing happens inside @openvtc/pnm-core's
// vaultUpsert (uses the holder's X25519 to authcrypt the VaultSecret JSON to
// the VTA's keyAgreement key) — independent of which transport carries the
// (also-encrypted, on DIDComm) request envelope.
async function doVaultUpsert(req: OffscreenVaultUpsertRequest) {
  const { session, holder, service } = await getVtaSession(req.vtaDid, req.restBaseUrl);
  type Params = Parameters<typeof vaultUpsert>[1];
  // The bridge protocol types secretKind / secret loosely (strings) to
  // avoid importing @openvtc/pnm-core's enums into bridge-protocol.ts. Cast at
  // this boundary — server-side canonical-schema validation is the real
  // authority anyway.
  const params = { holder, service, ...req.body } as unknown as Params;
  return await vaultUpsert(session, params);
}

// Vault — delete. No envelope; just an authenticated request.
async function doVaultDelete(req: OffscreenVaultDeleteRequest) {
  const { session, holder, service } = await getVtaSession(req.vtaDid, req.restBaseUrl);
  return await vaultDelete(session, { holder, service, ...req.body });
}

// Vault — release. Server returns an authcrypt JWE; @openvtc/pnm-core's
// vaultRelease unpacks it against the holder's private X25519 (which lives
// here in offscreen) and surfaces the cleartext secret.
async function doVaultRelease(req: OffscreenVaultReleaseRequest) {
  const { session, holder, service } = await getVtaSession(req.vtaDid, req.restBaseUrl);
  return await vaultRelease(session, { holder, service, ...req.body });
}

// Vault — proxy-login. The VTA performs the login at the bound third
// party and authcrypts the resulting SessionBlob to the holder's
// X25519. Offscreen unpacks the JWE (the holder's private key lives
// here) and returns the cleartext SessionBlob to the popup over the
// bridge. The bridge protocol types `target` loosely so it doesn't
// have to import @openvtc/pnm-core's narrowed SiteTarget enum; cast at this
// wire boundary — the server-side canonical-schema validation is the
// real authority.
async function doVaultProxyLogin(req: OffscreenVaultProxyLoginRequest) {
  const { session, holder, service } = await getVtaSession(req.vtaDid, req.restBaseUrl);
  type Params = Parameters<typeof vaultProxyLogin>[1];
  const params = { holder, service, ...req.body } as unknown as Params;
  const res = await vaultProxyLogin(session, params);

  // Drop any cookie jar before the blob crosses the bridge. The wallet holds
  // no `cookies` permission and never writes to the jar, so a `cookies` array
  // is session material with no possible consumer here — forwarding it would
  // only spread it into the popup's memory. The rest of the blob (the SIOP
  // id_token header) is what the wallet uses.
  const { cookies: _discardedCookieJar, ...sessionBlob } = res.sessionBlob;
  return { ...res, sessionBlob };
}

// Resolve + verify a DID for the consent prompt's verification badge. The
// core `verifyDid` never throws — it returns `{ resolved: false, error }` on
// failure — so this is a thin pass-through that just normalises the shape
// across the IPC boundary.
async function doVerifyDid(did: string): Promise<VerifyRpDidResult> {
  const v = await verifyDid(did);
  return {
    did: v.did,
    method: v.method,
    resolved: v.resolved,
    ...(v.domain ? { domain: v.domain } : {}),
    ...(v.alsoKnownAs ? { alsoKnownAs: v.alsoKnownAs } : {}),
    ...(v.error ? { error: v.error } : {}),
  };
}

// Sign a Trust-Task envelope. Two paths:
//
// 1. **Holder-signed (default).** When `asDid` is absent the envelope
//    is signed locally by the wallet's holder did:key #key-2 — the
//    same eddsa-jcs-2022 Data Integrity proof the wallet has emitted
//    since the beginning. Its purpose is the document type's
//    (`proofPurposeForDocumentType`): `authentication` for the holder's own
//    operational request to the RP — a relying party that binds proofs to
//    key roles (the did-hosting control plane does) refuses an
//    `assertionMethod` proof there — and `assertionMethod` only for the
//    approval types the VTA classifies the same way. The RP attributes the
//    request to the holder DID.
//
// 2. **Principal-signed via VTA (`asDid` set).** After a
//    `vault/proxy-login/0.1` session the RP authenticates the session
//    as the vault entry's `principalDid`, NOT the holder DID. Any
//    follow-up Trust Task the RP expects to be signed by the same
//    session identity must carry a proof whose
//    `verificationMethod = principalDid#<keyId>`. The holder doesn't
//    hold the principal's signing key (it lives at the VTA), so the
//    wallet routes via `vault/sign-trust-task` (`signAsEntry`): the VTA
//    canonicalises + signs + returns the signed envelope. Same
//    eddsa-jcs-2022 proof shape, just signed by a different key. An
//    approving approve-response or decision is signed at 0.4 on the
//    person's user verification (VTI-KEY-089, item 7a).
//
// An `asDid` this wallet cannot sign as is refused (`sign-identity.ts`), never
// served with the holder key in its place: the relying party would see a
// document claiming one identity and proved by another.
async function doSignTrustTask(
  vtaDid: string,
  params: SignTrustTaskParams,
  restBaseUrl: string | undefined,
): Promise<SignTrustTaskResult> {
  const envelope = params.envelope;
  const { signing } = await loadHolder(vtaDid);

  if (needsVault(params.asDid, signing.did)) {
    // Principal-signed path: find the matching vault entry, route via VTA
    // (over the VTA's preferred transport). `restBaseUrl` is only a REST
    // override — a connection without one still reaches the VTA over TSP or
    // DIDComm, so it must not gate the session.
    const vta = await getVtaSession(vtaDid, restBaseUrl);
    // Read to the end: the identity may sit on any page, and a short page is
    // not exhaustion — stopping at the first would refuse an identity held.
    const entries = await collectPages("vault/list", async (cursor) => {
      const page = await vaultList(vta.session, {
        holder: vta.holder,
        service: vta.service,
        ...(cursor ? { filter: { cursor } } : {}),
      });
      return {
        items: page.entries,
        ...(page.nextCursor !== undefined ? { nextCursor: page.nextCursor } : {}),
      };
    });
    const signer = chooseTrustTaskSigner(params.asDid, signing.did, entries);
    // Unreachable — `chooseTrustTaskSigner` refuses rather than answering
    // `holder` for an identity other than the holder — and kept so this
    // branch can only ever end in a VTA signature or a refusal.
    if (signer.kind !== "vault") {
      throw new SignAsUnavailableError(`cannot sign as ${params.asDid}`);
    }
    {
      // Ensure issuer is set on the envelope — the VTA rejects with
      // envelope_issuer_mismatch if it doesn't already match the
      // entry's principalDid. We don't silently rewrite either (matches
      // the VTA's policy); we just check and surface a clearer error
      // here than the RP-style mismatch reject from the server.
      const issuer = (envelope as { issuer?: unknown }).issuer;
      if (typeof issuer === "string" && issuer !== params.asDid) {
        throw new Error(
          `signTrustTask: envelope.issuer (${issuer}) does not match asDid (${params.asDid}); set envelope.issuer = asDid before calling`,
        );
      }
      const toSign: Record<string, unknown> = {
        ...envelope,
        issuer: params.asDid,
      };
      // The door is the agent's signing classification's: an approving
      // approve-response or decision goes to 0.4 on the person's user
      // verification (VTI-KEY-089, item 7a), never to 0.2.
      const signedEnvelope = await signAsEntry(vtaDid, restBaseUrl, signer.entryId, toSign);
      return { signedEnvelope, holderDid: params.asDid! };
    }
  }

  // Holder-signed path: no `asDid`, or `asDid` naming the holder itself.
  // signTrustTask mutates in place and returns the same reference; clone
  // first so the caller's input is preserved across the IPC boundary
  // (chrome.runtime.sendMessage serializes — a defensive copy is cheap and
  // makes the contract clear).
  // The purpose comes from the document's type, as the VTA's
  // `vault/sign-trust-task` decides it for the `asDid` path above: an
  // operational request is `authentication`, an approval or decision
  // (`auth/step-up/approve-response`, `task-consent/decision`,
  // `confirm/response`) is the holder's `assertionMethod`. The page has no say.
  const signedEnvelope = await signTrustTask({
    envelope: { ...envelope },
    signing,
    proofPurpose: proofPurposeForDocumentType(String((envelope as { type?: unknown }).type)),
  });
  return { signedEnvelope, holderDid: signing.did };
}

// ─── Step-up approver: one did:key per relying party ───
//
// The store is `@openvtc/pnm-core`'s `store/step-up-approver.ts`; this is its
// bridge. A refusal's `code` travels back with it, so the background can tell
// "needs the setup gesture" (`step-up-approver/setup-required`) from a failure. The background decides whether a page may ask at all (the origin's
// pinned RP) and raises the biometric prompt; every check that decides what may
// be *signed* runs here too, beside the key, so a background that skipped one
// still could not get a statement out of it. The PRF output arrives once, for
// one signature, and is never kept.
async function doStepUpApprover(
  req: OffscreenStepUpApproverRequest,
): Promise<Record<string, unknown>> {
  const store = new IndexedDBKVStore();
  const wrapFrom = (b64u: string | undefined) => {
    if (typeof b64u !== "string" || b64u.length === 0) {
      throw new Error("prfOutputB64u missing or empty");
    }
    return new ApproverPrfSecretWrap(base64url.decode(b64u));
  };
  switch (req.op) {
    case "identity": {
      const approverDid = await ensureStepUpApprover(store, req.audience, {
        ...(req.prfOutputB64u ? { secretWrap: wrapFrom(req.prfOutputB64u) } : {}),
      });
      return { approverDid };
    }
    case "check-step-up": {
      const p = req.params;
      const approverDid = await stepUpApproverDid(store, p?.audience);
      if (!approverDid) {
        throw Object.assign(
          new Error(
            `this wallet has no step-up approver for ${String(p?.audience)}; enrol one first`,
          ),
          { code: "step-up-approver/not-offered" },
        );
      }
      const payload = await checkStepUpApproval({
        request: p.request,
        operation: p.operation,
        audience: p.audience,
        approverDid,
      });
      return { approverDid, boundTo: payload.boundTo };
    }
    case "sign-step-up": {
      const p = req.params;
      return signStepUpApproval(store, {
        request: p.request,
        operation: p.operation,
        audience: p.audience,
        secretWrap: wrapFrom(req.prfOutputB64u),
      });
    }
    case "sign-enrol": {
      const p = req.params;
      // Enrolment only — a `decision` statement is signed by `sign-decision`,
      // after the action's digest is recomputed.
      if (p.purpose !== "enrol") throw new Error("only an enrolment statement is signed here");
      return signEnrolAttestation(store, {
        subject: p.subject,
        audience: p.audience,
        challenge: p.challenge,
        boundTo: p.boundTo,
        secretWrap: wrapFrom(req.prfOutputB64u),
      });
    }
    case "check-decision": {
      const p = req.params;
      const approverDid = await stepUpApproverDid(store, p?.audience);
      if (!approverDid) {
        throw Object.assign(
          new Error(
            `this wallet has no step-up approver for ${String(p?.audience)}; enrol one first`,
          ),
          { code: "step-up-approver/not-enrolled" },
        );
      }
      const payload = await checkDecisionApproval({
        subject: p.subject,
        action: p.action,
        decision: p.decision,
        audience: p.audience,
        approverDid,
      });
      return { approverDid, boundTo: payload.boundTo };
    }
    case "sign-decision": {
      const p = req.params;
      return signDecisionApproval(store, {
        subject: p.subject,
        action: p.action,
        decision: p.decision,
        audience: p.audience,
        secretWrap: wrapFrom(req.prfOutputB64u),
      });
    }
    default:
      throw new Error("unknown step-up approver operation");
  }
}

// ─── Onboarding: ephemeral did:key → VTA-minted holder did:key ───
// PREPARE resolves the VTA's transports, mints an ephemeral did:key, and
// persists it (so it survives the popup round-trip while the operator grants
// it).
//
// CONNECT authenticates as that ephemeral over DIDComm and runs the
// `provision-integration` flow: the VTA mints a fresh long-term admin DID
// + private keys + authorization VC under its own custody, then ships the
// material HPKE-sealed to the ephemeral did:key. The wallet adopts the
// VTA-minted DID as its holder identity (v4 persisted shape) and discards
// the ephemeral.
//
// Prior to M2C this path used `acl/swap-key` to rotate the ephemeral's ACL
// entry onto a wallet-self-derived `did:peer:2`. That made the wallet the
// minter of its own long-term identity — out of step with the rest of the
// stack (mediator setup, did-hosting setup, etc.) where every consumer's
// long-term identity is VTA-minted. M2C aligns the wallet with that model.

const ONBOARD_KEY = "onboard:pending";

/** How long a prepared ephemeral lives. Its secret is stored in the clear, and
 *  once the operator has run the grant command it holds that grant at the
 *  agent; an onboarding nobody finished must not leave it behind for good.
 *  Long enough to run the command and come back; a retry inside it reuses the
 *  same ephemeral, which is what the grant was written for. */
const ONBOARD_TTL_MS = 60 * 60 * 1000;

interface PendingOnboard {
  ephemeralSecret: Uint8Array;
  vtaDid: string;
  mediatorDid?: string;
  restBaseUrl?: string;
  /** ms since epoch; see {@link ONBOARD_TTL_MS}. */
  createdAt: number;
}

/** The pending onboarding, if one is still live. An expired one is deleted. */
async function readPendingOnboard(store: IndexedDBKVStore): Promise<PendingOnboard | undefined> {
  const pending = await store.get<PendingOnboard>(ONBOARD_KEY);
  if (!pending) return undefined;
  if (!(Date.now() - pending.createdAt < ONBOARD_TTL_MS)) {
    await store.delete(ONBOARD_KEY);
    return undefined;
  }
  return pending;
}

async function doOnboardPrepare(
  vtaDid: string,
  adminScope: AdminScope,
  context: string | undefined,
  personaHolder: boolean,
): Promise<OnboardPrepareResult> {
  const services = await resolveVtaServices(vtaDid);
  // Any transport `doOnboardConnect` can provision over will do — TSP
  // included, which is the only one a did:webs VTA may advertise. Refusing a
  // TSP-only agent here made the TSP path in connect unreachable.
  if (!services.tsp && !services.didcomm && !services.rest) {
    throw new Error(`${vtaDid} advertises no usable transport (TSPTransport, DIDCommMessaging or VTARest)`);
  }
  const eph = generateSigningIdentity();
  const store = new IndexedDBKVStore();
  const pending: PendingOnboard = {
    ephemeralSecret: eph.privateKey,
    vtaDid,
    ...(services.didcomm ? { mediatorDid: services.didcomm.mediatorDid } : {}),
    ...(services.rest ? { restBaseUrl: services.rest.baseUrl } : {}),
    createdAt: Date.now(),
  };
  await store.put(ONBOARD_KEY, pending);
  return {
    ephemeralDid: eph.did,
    // Built from the scope, in one tested place. The command grants exactly
    // the authority the wallet is about to inherit, and both ways of getting
    // it wrong are silent from here — see `grant-command.ts`.
    command: grantCommand({
      ephemeralDid: eph.did,
      adminScope,
      ...(context ? { context } : {}),
      personaHolder,
    }),
    ...(services.didcomm ? { mediatorDid: services.didcomm.mediatorDid } : {}),
    ...(services.tsp ? { tspMediatorDid: services.tsp.mediatorDid } : {}),
    ...(services.rest ? { restBaseUrl: services.rest.baseUrl } : {}),
  };
}

interface OnboardConnectParams {
  /** The context this wallet will live in — always named, never inferred.
   *  See `RuntimeOnboardConnectRequest.context`. */
  context: string;
  /** How wide the ACL entry the VTA writes for the minted admin should be. */
  adminScope: AdminScope;
  /** When `true`, asks the VTA to create {@link context} inline if it does
   *  not yet exist. Requires the ephemeral's grant to be unrestricted. */
  createIfMissing: boolean;
  /** Operator-supplied mediator, used only when the VTA published none.
   *  See the resolution note in `doOnboardConnect`. */
  mediatorDid?: string;
}

/** No mediator is known and the VTA published none — the caller should ask the
 *  operator for one and retry. Distinct from a generic failure because it is
 *  recoverable by a prompt rather than by giving up. */
export class MediatorRequiredError extends Error {
  readonly code = MEDIATOR_REQUIRED;
  constructor(readonly vtaDid: string) {
    super(
      `${vtaDid} publishes no mediator, and onboarding needs one to route ` +
        `through. Supply a mediator DID and try again.`,
    );
    this.name = "MediatorRequiredError";
  }
}

/**
 * Announce a phase change to whichever view is watching.
 *
 * Fire-and-forget by design: with no listener (popup closed, tab navigated
 * away) `sendMessage` rejects, and a failed progress ping must never take
 * down the onboarding it is merely narrating. Hence the swallowed catch —
 * this is the one place where discarding an error is the correct behaviour.
 */
function reportStage(stage: OnboardStage): void {
  void chrome.runtime
    .sendMessage({ type: RUNTIME_ONBOARD_PROGRESS, stage })
    .catch(() => {});
}

async function doOnboardConnect(params: OnboardConnectParams): Promise<OnboardConnectResult> {
  const store = new IndexedDBKVStore();
  const pending = await readPendingOnboard(store);
  if (!pending) throw new Error("no pending onboarding (or it expired) — prepare first");

  // Prefer the mediator the VTA published: a discovered value is authoritative,
  // and letting a typed-in override win could silently redirect a connection
  // that would otherwise have reached the right place. Only when the VTA
  // published nothing do we fall back to the operator's answer — not exotic,
  // since a bare `did:peer` VTA has no document to resolve.
  //
  // A mediator is no longer *mandatory*. Provisioning is an ordinary Trust Task
  // now, so a VTA advertising REST or TSP can be onboarded with no DIDComm
  // mediator in the picture at all. The prompt below therefore fires only when
  // a mediator is the sole remaining possibility and we have not been given
  // one; `buildVtaSession` raises if nothing usable is left.
  const mediatorDid = pending.mediatorDid ?? params.mediatorDid;
  const advertised = await resolveVtaServices(pending.vtaDid).catch(() => ({}) as VtaServices);
  if (!mediatorDid && !advertised.rest && !advertised.didcomm && !advertised.tsp) {
    // Carries a stable code so the caller can render a prompt and retry with
    // `mediatorDid`, rather than regex-matching this sentence (R3.7).
    throw new MediatorRequiredError(pending.vtaDid);
  }

  // Reconstruct the operator-granted ephemeral as both an X25519 DIDComm
  // identity (authcrypt sender) AND an Ed25519 signing identity. The
  // SIGNING identity is what signs the BootstrapRequest VP; its Ed25519
  // seed is ALSO the recipient secret the sealed bundle is HPKE-encrypted
  // to (via Montgomery clamping — same derivation @noble/curves and the
  // VTA's Rust side both use). One key, three roles.
  const ephSigning = signingIdentityFromSecret(new Uint8Array(pending.ephemeralSecret));
  const ka = didcommKeyAgreementFromSigning(ephSigning);
  const ephemeral = Identity.fromSecretJwk({
    did: ephSigning.did,
    kid: ka.keyAgreementKid,
    jwk: ka.secretJwk,
  });

  reportStage("resolving-agent");

  // Round-trip: build VP → send as a Trust Task over the VTA's advertised
  // transports → open the sealed reply → extract MinimalAdminReply. The
  // pipeline lives in @openvtc/pnm-core/provision; offscreen.ts wires the
  // session in.
  //
  // The session speaks as the **ephemeral**, not the holder — the holder is
  // what this call is about to mint. That is also why it cannot use the warm
  // mediator pool, which authenticates as the holder: every connection here is
  // opened fresh for the ephemeral and closed when we are done.
  //
  // DIDComm leads for onboarding specifically. The chain is otherwise
  // TSP-first, but a TSP reply timeout is a hard failure by design (a mutation
  // may already have applied, and provisioning is as mutating as it gets), and
  // TSP delivery to a *just-granted ephemeral* has never been exercised — the
  // enrolled holder's mailbox is live-validated, the ephemeral's is a transient
  // auth session. Leading with DIDComm keeps the proven path proven while still
  // letting a VTA that advertises no DIDComm onboard over TSP or REST, which is
  // the capability that was missing entirely. Promote TSP here once an
  // ephemeral round-trip is confirmed against a live mediator.
  reportStage("connecting-mediator");
  const conns = new Map<string, Promise<MediatorConnection>>();
  const connect: MediatorConnector = (m) => {
    let c = conns.get(m);
    if (!c) {
      c = connectMediatorSession({
        holder: ephemeral,
        mediatorDid: m,
        vtaDid: pending.vtaDid,
        netPolicy: walletNetPolicy(),
      });
      conns.set(m, c);
    }
    return c;
  };
  // An operator-supplied mediator is the answer to "the VTA published none", so
  // it stands in for the DIDComm service the document does not carry.
  const services: VtaServices = {
    ...advertised,
    ...(advertised.didcomm || !mediatorDid ? {} : { didcomm: { mediatorDid } }),
  };
  let adminReply;
  try {
    reportStage("provisioning");
    const { session } = await buildVtaSession(
      pending.vtaDid,
      { holder: ephemeral, signing: ephSigning },
      connect,
      { didcommFirst: true, services },
    );
    adminReply = await runProvisionIntegration({
      sender: session,
      ephemeralSigning: ephSigning,
      vtaDid: pending.vtaDid,
      context: params.context,
      adminScope: params.adminScope,
      ...(params.createIfMissing ? { createContext: true } : {}),
      note: "browser-plugin onboarding",
    });
  } finally {
    for (const c of conns.values()) await c.then((x) => x.close()).catch(() => {});
  }

  // Adopt the VTA-minted identity as the wallet's holder. The adopter
  // decodes the multibase private keys, cross-checks X25519 = Montgomery
  // (Ed25519 seed), cross-checks the did:key identifier matches the
  // Ed25519 pubkey, and produces the seed-only persistence shape v4
  // expects.
  //
  // **Always install plaintext.** Encryption is the popup's job — the
  // post-onboard prompt runs the WebAuthn ceremony in a visible context
  // with a fresh user gesture, then re-wraps the record in place via
  // `rewrapHolderV4Secret`. Trying to encrypt directly from the
  // offscreen document doesn't work: offscreen is hidden by design, so
  // `navigator.credentials.{create,get}` either rejects with
  // NotAllowedError or hangs forever waiting for a user gesture that
  // can never arrive. The previous logic guarded against this by
  // catching a "declined to wrap" error from the underlying wrap, but
  // the multi-VTA wrap reuse (PR 1) changed the failure mode from a
  // synchronous throw into a hanging `.get` ceremony.
  //
  // `secretEncrypted: false` is therefore the unconditional return.
  // The popup compares against `secretEncrypted` in its
  // `pendingConnect` handling and unconditionally surfaces the
  // post-onboard encrypt prompt (PR #32/#35) so the operator can opt
  // into encryption when they choose.
  reportStage("installing-identity");
  const holderInputs = holderInputsFromAdminReply(adminReply);
  await installVtaMintedHolder(store, holderInputs);

  // Record THIS agent's relay as its inbox.
  //
  // Keyed by agent, because that is what an inbox is. A v4 holder is a
  // `did:key` with no service endpoint and the wallet publishes its relay to
  // nobody, so an executor can only push through the mediator it already
  // knows — its own. Onboarding at a second agent therefore adds an inbox; it
  // does not move the first one, which would take the first agent's pushes
  // with it. Setup has always claimed the relay was "set up automatically from
  // your agent" while nothing wrote it and the setting fell back to a
  // hardcoded demo host; this is the line that makes the sentence true.
  //
  // `services.didcomm` is the advertised mediator with the operator's answer
  // to `MediatorRequiredError` folded in, so an agent that publishes none but
  // was onboarded with a supplied relay records that one — as `operator`,
  // because a person chose it and `followAgentInbox` must not later find the
  // agent still advertising nothing and treat the pin as stale.
  //
  // A TSP-only agent pushes through the mediator its `TSPTransport` names,
  // and the inbox session there carries TSP frames beside DIDComm ones, so
  // that mediator is its inbox (`agentRelayMediator`). An agent advertising
  // no mediator at all leaves no entry, which is the honest state: it cannot
  // push to this wallet, and the self-test says so rather than naming a relay
  // nobody was asked about.
  const advertisedInbox = agentRelayMediator(services);
  if (advertisedInbox) {
    const source = agentRelayMediator(advertised) === advertisedInbox ? "agent" : "operator";
    await setInbox(pending.vtaDid, { did: advertisedInbox, source });
    console.info("[pnm onboard] inbox for", pending.vtaDid, "=", advertisedInbox, `(${source})`);
  }

  await store.delete(ONBOARD_KEY);
  // The new holder is one of the member's devices now: register it, so its
  // first sign-in need not. Not awaited — onboarding has succeeded either way.
  enrolDeviceInBackground(pending.vtaDid, pending.restBaseUrl);
  return {
    holderDid: adminReply.adminDid,
    role: "admin",
    // The agent's account of what it wrote, not this wallet's of what it
    // asked for. `runProvisionIntegration` reads both off the reply's summary
    // and falls back honestly when an agent does not echo them.
    context: adminReply.context,
    adminScope: adminReply.adminScope,
    secretEncrypted: false,
  };
}

/**
 * The contexts the pending onboarding's ephemeral can see at the agent.
 *
 * Runs between `prepare` and `connect`, as the **ephemeral** — the wallet has
 * no holder identity yet, which is what the whole provisioning is about, so
 * the warm session pool (`getVtaSession`, authenticating as the holder) is not
 * available and would be the wrong identity anyway.
 *
 * Read-only and cheap, and every connection it opens is closed before it
 * returns: unlike `doOnboardConnect` this can be called more than once — the
 * operator may go back and forth over the picker — and a leaked mediator
 * socket per visit is a real cost for a screen someone is reading.
 */
async function doOnboardContexts(): Promise<{ contexts: Array<{ id: string; name: string }> }> {
  const store = new IndexedDBKVStore();
  const pending = await readPendingOnboard(store);
  if (!pending) throw new Error("no pending onboarding (or it expired) — prepare first");

  const ephSigning = signingIdentityFromSecret(new Uint8Array(pending.ephemeralSecret));
  const ka = didcommKeyAgreementFromSigning(ephSigning);
  const ephemeral = Identity.fromSecretJwk({
    did: ephSigning.did,
    kid: ka.keyAgreementKid,
    jwk: ka.secretJwk,
  });

  const advertised = await resolveVtaServices(pending.vtaDid).catch(() => ({}) as VtaServices);
  const services: VtaServices = {
    ...advertised,
    ...(advertised.didcomm || !pending.mediatorDid
      ? {}
      : { didcomm: { mediatorDid: pending.mediatorDid } }),
  };

  const conns = new Map<string, Promise<MediatorConnection>>();
  const connect: MediatorConnector = (m) => {
    let c = conns.get(m);
    if (!c) {
      c = connectMediatorSession({
        holder: ephemeral,
        mediatorDid: m,
        vtaDid: pending.vtaDid,
        netPolicy: walletNetPolicy(),
      });
      conns.set(m, c);
    }
    return c;
  };
  try {
    const { session } = await buildVtaSession(
      pending.vtaDid,
      { holder: ephemeral, signing: ephSigning },
      connect,
      { didcommFirst: true, services },
    );
    const contexts = await contextsList(session, {
      holder: { did: ephSigning.did },
      service: { did: pending.vtaDid },
    });
    return { contexts: contexts.map((c) => ({ id: c.id, name: c.name })) };
  } finally {
    for (const c of conns.values()) await c.then((x) => x.close()).catch(() => {});
  }
}

/** Inspect the persisted holder identity without unwrapping the secret. The
 *  popup calls this on mount so it can detect a stale v3 record (pre-M2C
 *  identity migration) and prompt the operator to re-onboard rather than
 *  landing in a half-broken connected view. */
async function doHolderState() {
  return holderIdentityState(new IndexedDBKVStore());
}

/** Seed the in-memory AES cache with the popup-derived PRF output.
 *  After this, `WebAuthnPrfSecretWrap.unwrap()` finds the cached key
 *  and decrypts without prompting — the offscreen ops that load the
 *  holder identity (vault list, login, sign trust task, etc.) start
 *  succeeding. */
async function doUnlockPrf(prfOutput: Uint8Array): Promise<void> {
  if (!(prfOutput instanceof Uint8Array) || prfOutput.length === 0) {
    throw new Error("UNLOCK_PRF: prfOutput missing or not bytes");
  }
  await WebAuthnPrfSecretWrap.seedCachedKeyFromPrfOutput(prfOutput);
}

/** Tell the popup whether the wallet is currently locked.
 *  See `RuntimeWalletLockStateResponse` for the semantics —
 *  `encrypted: false` short-circuits the unlock prompt entirely
 *  (passthrough wallets don't need one).
 *
 *  Multi-VTA: `vtaDid` selects which VTA's record to inspect. The
 *  PRF cache itself is module-scoped (one credential covers every
 *  wallet on this device), so `unlocked` is the same regardless of
 *  which VTA — only `encrypted` differs per record. */
async function doWalletLockState(
  vtaDid?: string,
): Promise<{ encrypted: boolean; unlocked: boolean }> {
  const state = await holderIdentityState(new IndexedDBKVStore(), vtaDid);
  if (state.kind !== "v4") {
    // v3 wallets surface via the migration banner; "none" surfaces
    // via OnboardView. Neither needs an unlock; report unencrypted.
    return { encrypted: false, unlocked: false };
  }
  const encrypted = state.wrapAlgorithm !== "passthrough";
  // Plaintext wallets are never "locked" — the load path doesn't
  // need WebAuthn. Report unlocked for consistency.
  if (!encrypted) return { encrypted: false, unlocked: true };
  return { encrypted: true, unlocked: WebAuthnPrfSecretWrap.isUnlocked() };
}

/** Delete the per-VTA holder record from IndexedDB. The connection
 *  store entry is cleared separately by the popup (zustand local
 *  state); this only handles the IndexedDB row, which the popup
 *  can't reach from a visible context. Idempotent — no-op if the
 *  record was already deleted (the wallet wasn't onboarded at this
 *  VTA, or a parallel Forget already ran). */
async function doForgetHolderRecord(vtaDid: string): Promise<void> {
  await forgetHolderRecord(new IndexedDBKVStore(), vtaDid);
}

/** Re-resolve the VTA's currently-advertised transports by fetching its
 *  DID document. Onboarding bakes `restBaseUrl` + `mediatorDid` into
 *  the persisted `connection` slot once at first connect; a VTA that
 *  later disables a transport leaves the cached value pointing at a
 *  dead endpoint. The popup calls this on mount + on connection change
 *  so the cache stays aligned with what the VTA currently advertises.
 *
 *  Returns the same shape as `doOnboardPrepare`'s services snapshot —
 *  `restBaseUrl` and/or `mediatorDid` each present iff the VTA carries
 *  the matching `#vta-rest` / `#vta-didcomm` service entry. */
async function doRefreshVtaTransports(
  vtaDid: string,
): Promise<{ restBaseUrl?: string; mediatorDid?: string; tspMediatorDid?: string }> {
  const services = await resolveVtaServices(vtaDid);
  return {
    ...(services.rest ? { restBaseUrl: services.rest.baseUrl } : {}),
    ...(services.didcomm ? { mediatorDid: services.didcomm.mediatorDid } : {}),
    ...(services.tsp ? { tspMediatorDid: services.tsp.mediatorDid } : {}),
  };
}

/** Convey a push WakeHandle to the connected VTA via `device/set-wake/0.1`.
 *  The service worker obtained the handle from the gateway (`push/register`);
 *  this step tells the VTA which gateway+handle to provision so the VTA (or
 *  its mediator) can trigger contentless wakes. Runs in offscreen because
 *  set-wake authcrypts to the VTA — the holder identity only unwraps here. */
async function doSetWake(req: OffscreenSetWakeRequest): Promise<{
  pushCapable: boolean;
  triggerPolicy?: { allowedTriggers: string[] };
}> {
  const { session, holder, service } = await getVtaSession(req.vtaDid, req.restBaseUrl);
  return setDeviceWake(session, {
    holder,
    service,
    ...(req.wakeHandle ? { wakeHandle: req.wakeHandle } : {}),
    ...(req.pushPlatform ? { pushPlatform: req.pushPlatform } : {}),
    ...(req.suggestedTriggers ? { suggestedTriggers: req.suggestedTriggers } : {}),
  });
}

/** List the contexts the wallet's holder has access to at the connected
 *  VTA. The popup's AddEntryForm calls this on mount so the context
 *  dropdown shows the real list (not just contexts already seen on
 *  loaded vault entries). Returns the popup-narrow shape (`id` + `name`)
 *  so the bridge doesn't have to relay BIP-32 paths and timestamps the
 *  UI doesn't use. */
async function doListContexts(req: {
  vtaDid: string;
  restBaseUrl: string;
}): Promise<{ contexts: Array<{ id: string; name: string }> }> {
  const { session, holder, service } = await getVtaSession(req.vtaDid, req.restBaseUrl);
  const contexts = await contextsList(session, { holder, service });
  return { contexts: contexts.map((c) => ({ id: c.id, name: c.name })) };
}

/** List the webvh DIDs the VTA hosts, optionally scoped to one context.
 *  The popup's AddEntryForm calls this with the selected context to
 *  populate the Persona-DID dropdown for a did-self-issued entry — these
 *  are the DIDs the VTA can mint a SIOP id_token AS. Returns the
 *  popup-narrow shape (`did` + `contextId`); the wire record carries
 *  more (serverId, scid, …) the UI doesn't use. */
async function doListDids(req: {
  vtaDid: string;
  restBaseUrl: string;
  contextId?: string;
}): Promise<{ dids: Array<{ did: string; contextId: string; signingKeyId?: string }> }> {
  const { session, holder, service } = await getVtaSession(req.vtaDid, req.restBaseUrl);
  const dids = await didsList(session, {
    holder,
    service,
    ...(req.contextId ? { contextId: req.contextId } : {}),
  });
  // The VTA says which key it signs with as each DID, so the vault form need
  // not resolve the document to guess (`signingKeyId`).
  return {
    dids: dids.flatMap((d) =>
      d.contextId
        ? [{ did: d.did, contextId: d.contextId, ...(d.signingKeyId ? { signingKeyId: d.signingKeyId } : {}) }]
        : [],
    ),
  };
}

/** Create a new context at the connected VTA. Requires the wallet's
 *  holder to be a super-admin; context-admins surface as Forbidden
 *  (the VTA's `SuperAdminAuth` gate rejects). Used by AddEntryForm's
 *  "+ New context…" inline-create path. */
async function doCreateContext(req: {
  vtaDid: string;
  restBaseUrl: string;
  id: string;
  name?: string;
  description?: string;
}): Promise<{ id: string; name: string }> {
  const { session, holder, service } = await getVtaSession(req.vtaDid, req.restBaseUrl);
  const created = await contextsCreate(session, {
    holder,
    service,
    id: req.id,
    ...(req.name ? { name: req.name } : {}),
    ...(req.description ? { description: req.description } : {}),
  });
  return { id: created.id, name: created.name };
}

/** Resolve a DID and return the plausible `signingKeyId` candidates.
 *  did:key is purely lexical; did:peer / did:webvh / did:web walk the
 *  network resolver. Never throws — the result carries an `error`
 *  string on failure so the popup can render it without crashing. */
async function doDeriveSigningKeyId(did: string) {
  return deriveSigningKeyId(did);
}

// ─── Warm mediator-session pool ───
// One authenticated, live-delivery session per mediator DID, reused for every
// operation against that mediator (DIDComm login, step-up, and the
// RP-initiated inbound `confirm` path). This eliminates the per-operation
// connect+auth+resolve+teardown that made DIDComm slower than REST — after the
// first connect, a round-trip is just pack → WS send → WS recv → unpack.
//
// Sessions are held at module scope so neither they nor their WebSockets are
// GC'd while the offscreen doc lives. The DID resolutions they perform
// (mediator + VTA) are cached in vti-didcomm-js, so even a cold reconnect is
// cheap on the second hit.
type MediatorState = "connecting" | "live" | "closed";
// Pool key is `${mediatorDid}|${vtaDid}` (a composite). The same
// mediator can host sessions for multiple holder DIDs — one per VTA
// the wallet has onboarded — so a mediator-only key would collide.
// The separator `|` is OK because DIDs never contain it.
const POOL_KEY_SEP = "|";
function poolKey(mediatorDid: string, vtaDid: string): string {
  return mediatorDid + POOL_KEY_SEP + vtaDid;
}
function parsePoolKey(key: string): { mediatorDid: string; vtaDid: string } {
  const idx = key.indexOf(POOL_KEY_SEP);
  return { mediatorDid: key.slice(0, idx), vtaDid: key.slice(idx + 1) };
}
const warmPool = new Map<string, Promise<MediatorConnection>>();
const mediatorState = new Map<string, MediatorState>();
// Inbound reconnect backoff. A dropped (or failed-to-open) inbox session must
// keep retrying — a mediator outage longer than one retry used to leave the
// listener dead, silently missing every consent request until the worker
// happened to reboot (R1.5). Start at 2s, double on each failure up to 60s;
// reset to the base on a successful (re)connect.
const INBOUND_RECONNECT_BASE_MS = 2_000;
const INBOUND_RECONNECT_MAX_MS = 60_000;
// Per-VTA backoff state + the pending retry timer, so retries for one holder
// don't stack and a persistently-down mediator keeps getting retried with a
// growing delay rather than dying after the first failed attempt.
const inboundBackoff = new Map<
  string,
  { delayMs: number; timer: ReturnType<typeof setTimeout> | undefined }
>();

// The inbox mediator for ONE agent, read fresh each time.
//
// Per-agent, not per-wallet. A v4 holder is a `did:key` with no service
// endpoint and the wallet publishes its relay to nobody, so an executor can
// only push through a mediator it already knows — its own. A wallet onboarded
// at two agents on different mediators has to listen at both, as each agent's
// holder. This was a single wallet-wide DID: whichever agent it named was
// reachable, and every other agent's pushes went nowhere, silently.
//
// Read rather than memoised. The previous cache was justified as keeping the
// per-session "is this our inbox?" check synchronous inside `onClose`, but
// that check is awaited into `isInbox` before the closure is built — it bought
// nothing and went stale whenever settings were written from the options page,
// a different context. IndexedDB is shared; these paths are not hot.
//
// `undefined` means this agent has no inbox and cannot reach the wallet. Every
// caller decides what that means for it rather than substituting a relay.
async function inboxMediatorFor(vtaDid: string): Promise<string | undefined> {
  return inboxFor(await getSettings(), vtaDid)?.did;
}

/** Every (agent → relay) pair this wallet should be listening on. */
async function allInboxes(): Promise<Map<string, string>> {
  const settings = await getSettings();
  return new Map(Object.entries(settings.inboxes ?? {}).map(([vta, rec]) => [vta, rec.did]));
}

/** The inbox for a path that cannot proceed without one. Throws a coded error
 *  rather than returning `undefined`, so a caller that must open a session
 *  fails loudly instead of half-working. */
export class NoInboxMediatorError extends Error {
  readonly code = INBOX_NOT_CONFIGURED;
  constructor(readonly vtaDid: string) {
    super(
      `no inbox relay is configured for ${vtaDid}, so that agent cannot push ` +
        `to this wallet. Onboarding sets one from the agent; re-connect to it, ` +
        `or set one under Setup → Message routing.`,
    );
    this.name = "NoInboxMediatorError";
  }
}

async function requireInboxMediator(vtaDid: string): Promise<string> {
  const did = await inboxMediatorFor(vtaDid);
  if (!did) throw new NoInboxMediatorError(vtaDid);
  return did;
}

/** Snapshot of every known mediator session's state, for the demo UI.
 *  Multi-VTA: now one entry per (mediator, vtaDid) pair, not just per
 *  mediator. The demo UI groups by `mediatorDid` for display. */
function statusSnapshot(): { mediatorDid: string; vtaDid: string; state: MediatorState }[] {
  return [...mediatorState.entries()].map(([key, state]) => {
    const { mediatorDid, vtaDid } = parsePoolKey(key);
    return { mediatorDid, vtaDid, state };
  });
}

/** Get (or lazily open) the warm session for a `(mediator, vtaDid)`
 *  pair. The session authenticates AS the holder of `vtaDid`; multi-VTA
 *  installs run one session per VTA (each holder DID needs its own
 *  authenticated channel with the mediator). Reuses a live session;
 *  transparently reconnects one that has dropped. */
async function getWarmSession(
  mediatorDid: string,
  vtaDid: string,
): Promise<MediatorConnection> {
  const key = poolKey(mediatorDid, vtaDid);
  const existing = warmPool.get(key);
  if (existing) {
    const conn = await existing.catch(() => null);
    // `isOpen` alone is not enough: a socket the mediator closed while the
    // machine slept still reads open. Past its token's expiry it is dead
    // whatever the browser says. See `warm-session-health.ts`.
    if (conn && isReusable(conn, Date.now())) return conn;
    // Only drop the entry if it is still the one we looked at. A concurrent
    // caller may already have replaced it with a fresh connection.
    if (warmPool.get(key) === existing) warmPool.delete(key);
    // Nothing new is handed this connection, but a concurrent request may
    // still be using it, so it is retired rather than closed under that
    // request. A deliberate `close()` does not fire `onClose`, and it does not
    // need to: the connection opened below is this pair's replacement and
    // re-attaches the inbox handlers. An inbound message that arrives on both
    // meanwhile is one id, recorded once by the pending store.
    if (conn) retireConnection(conn);
  }

  mediatorState.set(key, "connecting");
  const pending = createWarmSession(mediatorDid, vtaDid).then(
    (conn) => {
      mediatorState.set(key, "live");
      return conn;
    },
    (err) => {
      mediatorState.set(key, "closed");
      warmPool.delete(key);
      throw err;
    },
  );
  warmPool.set(key, pending);
  return pending;
}

/**
 * Drop a pooled connection that can no longer be trusted, and close it.
 *
 * A no-op unless `conn` is still the pool's entry for `key`, so a late signal
 * about an old connection cannot evict its replacement. A deliberate `close()`
 * does not fire `onClose`, so an inbox is re-armed here. Otherwise the agent
 * could not reach this wallet until something else happened to open a session.
 */
async function evictWarmSession(
  key: string,
  conn: MediatorConnection,
  reason: string,
): Promise<void> {
  const entry = warmPool.get(key);
  if (!entry || (await entry.catch(() => null)) !== conn) return;
  if (warmPool.get(key) !== entry) return; // replaced while we awaited
  warmPool.delete(key);
  mediatorState.set(key, "closed");
  conn.close();
  const { mediatorDid, vtaDid } = parsePoolKey(key);
  console.info("[pnm mediator] dropped session for", vtaDid, "at", mediatorDid, "—", reason);
  if (mediatorDid === (await inboxMediatorFor(vtaDid))) scheduleInboundReconnect(vtaDid);
}

// The machine slept: every pooled socket is suspect. Timers do not run during
// sleep, so the first tick after wake arrives late, and that is the only
// signal an offscreen document gets. Dropping them all costs a reconnect each.
// Keeping one the mediator closed meanwhile costs a request that hangs for 30
// seconds and then fails.
startWakeWatch({
  onWake: (gapMs) => {
    console.info(`[pnm mediator] woke after ${Math.round(gapMs / 1000)}s; reconnecting sessions`);
    for (const [key, entry] of warmPool) {
      void entry.then(
        (conn) => evictWarmSession(key, conn, "machine slept"),
        () => undefined, // never connected, so nothing to close
      );
    }
  },
});

async function createWarmSession(
  mediatorDid: string,
  vtaDid: string,
): Promise<MediatorConnection> {
  const { identity, signing } = await loadHolder(vtaDid);
  const isInbox = mediatorDid === (await inboxMediatorFor(vtaDid));
  const key = poolKey(mediatorDid, vtaDid);
  // Set once the connection exists. The timeout hook only fires for a
  // request sent on it, so it is never read before then.
  let self: MediatorConnection | undefined;
  const conn = await connectMediatorSession({
    holder: identity,
    mediatorDid,
    netPolicy: walletNetPolicy(),
    // No fixed peer for a shared session; the session resolves each reply's
    // sender on demand. Seed with our own DID (harmless) to satisfy the API;
    // each operation resolves its real VTA target separately (cached).
    vtaDid: identity.did,
    onClose: () => {
      // A connection the pool has already replaced is closed by the mediator
      // when the replacement authenticates, and that is not a drop: the
      // replacement holds the pair and carries the inbox. Acting on it deleted
      // the replacement and started a reconnect duel (see `isSuperseded`).
      const entry = warmPool.get(key);
      void isSuperseded(entry, () => self).then((superseded) => {
        if (superseded) return;
        if (warmPool.get(key) === entry) warmPool.delete(key);
        mediatorState.set(key, "closed");
        // Keep the inbound path alive: re-arm THIS VTA's inbox session
        // under the same holder, with backoff that survives a prolonged
        // outage. Multi-VTA: each holder has its own session, so the re-arm
        // targets the specific (mediator, vtaDid) that dropped, not the
        // aggregate. `onClose` fires only on an UNEXPECTED drop (not our own
        // `close()`), so a deliberately-forgotten VTA isn't re-armed here.
        if (isInbox) scheduleInboundReconnect(vtaDid);
      });
    },
    // A request that got no reply may have gone into a socket that is dead
    // without having closed. The request still fails, since it may have been
    // applied, but this connection is not handed to the next one.
    onReplyTimeout: () => {
      // The next session for this agent goes over REST, if it has one.
      mediatorFallback.noteNoReply(vtaDid, mediatorDid, Date.now());
      if (self) void evictWarmSession(key, self, "reply timeout");
    },
  });
  self = conn;
  // Attach the inbound confirm handler whenever this session is THIS agent's
  // inbox — regardless of which operation first opened it.
  if (isInbox) {
    // Return the promise: the transport awaits it and acks only once the
    // message is durably recorded (R1.6).
    conn.onInbound((message, _thid, sender) =>
      onInboundMessage(conn, identity, signing, vtaDid, message, sender.did),
    );
    // The same inbox over TSP. One socket carries both, so an executor that
    // pushes over TSP reaches the identical pipeline — same proof check, same
    // dedup, same persist-before-ack — with `unpackInboundTsp` supplying the
    // one thing that differs: turning a sealed frame into the message shape,
    // and proving the sender while it does.
    conn.onInboundTsp((bytes) =>
      onInboundTspFrame(conn, identity, signing, vtaDid, bytes, false),
    );
  }
  return conn;
}

// ─── Mediator Lens ───────────────────────────────────────────────────────────
//
// The console's view of a mediator, over the session the wallet already holds
// with it. A mediator answers Trust Tasks addressed to its own DID, so the
// channel below is an ordinary `DidcommVtaTransport` whose "VTA" is the
// mediator and which has no forward wrap: the authcrypt goes straight to the
// relay that terminates it. Everything else is inherited — the holder signs the
// document (SPEC §7.2 item 7a), the reply is matched by `thid` and its proof
// checked against the mediator's DID, and a refusal arrives as a coded error.

/** A refusal the lens raises itself, before any mediator is asked. */
class MediatorLensError extends Error {
  constructor(
    readonly code: string,
    message: string,
  ) {
    super(message);
    this.name = "MediatorLensError";
  }
}

function mediatorFailure(e: unknown): RuntimeMediatorResponse {
  if (e instanceof MediatorLensError) return { ok: false, error: e.message, code: e.code };
  return relayFailure(e);
}

/** Every (relay, agent) pair this document has opened a session for. */
function pooledPairs(): { mediatorDid: string; vtaDid: string }[] {
  return statusSnapshot().map(({ mediatorDid, vtaDid }) => ({ mediatorDid, vtaDid }));
}

interface LensSession {
  conn: MediatorConnection;
  channel: DidcommVtaTransport;
  caller: MediatorCaller;
  isInbox: boolean;
}

/**
 * The channel to `mediatorDid`, authenticated as `vtaDid`'s holder — refused
 * unless the wallet already uses that relay for that agent (`mayOperateMediator`
 * says why that is the whole boundary).
 */
async function lensSession(mediatorDid: string, vtaDid: string): Promise<LensSession> {
  const settings = await getSettings();
  const decision = mayOperateMediator(
    { mediatorDid, vtaDid },
    { inboxes: settings.inboxes ?? {}, pooled: pooledPairs() },
  );
  if (!decision.ok) throw new MediatorLensError(decision.code, decision.reason);
  const conn = await getWarmSession(mediatorDid, vtaDid);
  const { identity: holder, signing } = await loadHolder(vtaDid);
  const channel = new DidcommVtaTransport({
    bridge: new MediatorSessionBridge(conn),
    holder,
    signing,
    // The mediator is the counterparty: its key-agreement key is the authcrypt
    // recipient and its DID the audience the proof binds. No `mediator` option,
    // so no forward wrap — this message is for the relay itself.
    vta: conn.mediator,
    timeoutMs: 20_000,
    // The mediator signs its `messaging/*` replies for a purpose of its own
    // choosing. Only the VTA, the VTC and the did-hosting RP are held to
    // `authentication` (VTI #1740, affinidi-webvh-service #213); the proof
    // must still verify as the mediator.
    replyProofPurpose: "any",
  });
  return {
    conn,
    channel,
    caller: { holder: { did: holder.did }, mediator: { did: conn.mediator.did } },
    isInbox: decision.isInbox,
  };
}

/** The mediator's release, from its public `readyz`. Best effort: a failure is
 *  reported, never thrown, because the lens can still say what it found. */
async function mediatorVersion(
  mediatorDid: string,
): Promise<{ version?: string; versionError?: string }> {
  try {
    const { restEndpoint } = await resolveMediatorEndpoint(mediatorDid, {
      netPolicy: walletNetPolicy(),
    });
    const url = `${restEndpoint.replace(/\/+$/, "")}/readyz`;
    const res = await withFetchTimeout(undefined, 5_000)(url, { redirect: "error" });
    const body = (await res.json().catch(() => ({}))) as { version?: unknown };
    if (typeof body.version === "string" && body.version) return { version: body.version };
    return { versionError: `${originOf(url) ?? url} answered readyz without a version` };
  } catch (e) {
    // A fetch that fails at the network layer while this wallet holds a live
    // session with the same mediator is a CORS refusal, not an outage: the
    // mediator's health routes sit outside its CORS layer (fixed upstream,
    // tdk-rs — health routes answer browsers from 0.29.3). Said structurally,
    // never read off the message (R3.7).
    if (e instanceof TypeError) {
      return {
        versionError:
          "the mediator's /readyz does not answer a browser (it sends no CORS headers), " +
          "so its release cannot be read from here",
      };
    }
    return { versionError: e instanceof Error ? e.message : String(e) };
  }
}

async function doMediatorOp(op: MediatorOp): Promise<MediatorOpResult> {
  switch (op.kind) {
    case "task": {
      // An allow-list on top of the mediator's own authorisation — see
      // `LENS_TASK_TYPES` for what is absent and why.
      if (!isLensTask(op.params.type)) {
        throw new MediatorLensError(
          "mediator/task-not-offered",
          `${op.params.type} is not something the lens runs.`,
        );
      }
      const { channel, caller } = await lensSession(op.mediatorDid, op.vtaDid);
      // Minted here, from the two members the carrier may carry: the device
      // decides issuer, recipient, id and time, and the channel signs.
      const envelope = buildTrustTask(op.params.type, op.params.payload, {
        issuer: caller.holder.did,
        recipient: caller.mediator.did,
      });
      const result = await channel.send<Record<string, unknown>>(envelope, {
        expectedResponseType: `${op.params.type}#response`,
      });
      return { kind: "accepted", result };
    }
    case "probe": {
      const { caller, isInbox } = await lensSession(op.mediatorDid, op.vtaDid);
      return {
        mediatorDid: op.mediatorDid,
        vtaDid: op.vtaDid,
        holderDid: caller.holder.did,
        isInbox,
        ...(await mediatorVersion(op.mediatorDid)),
      };
    }
    case "locate": {
      const services = await resolveVtaServices(op.did);
      const mediatorDid = agentRelayMediator(services);
      return { did: op.did, ...(mediatorDid ? { mediatorDid } : {}) };
    }
    case "relays": {
      const settings = await getSettings();
      const states = new Map(statusSnapshot().map((s) => [`${s.mediatorDid}|${s.vtaDid}`, s.state]));
      return knownRelays(
        { inboxes: settings.inboxes ?? {}, pooled: pooledPairs() },
        (p) => states.get(`${p.mediatorDid}|${p.vtaDid}`),
      ) satisfies KnownRelay[];
    }
  }
}

// ── Room files ──────────────────────────────────────────────────────────────
//
// The file key is asked for, used and dropped in this document and nowhere
// else; see `room-files-offscreen.ts`.

installRoomFilesPort({
  async agent(vtaDid, restBaseUrl) {
    const { session } = await getVtaSession(vtaDid, restBaseUrl);
    // The presentations are minted for the DID that signs to the agent, and the
    // host refuses one presented by anyone else — so the room leg signs with
    // the same identity.
    const { signing } = await loadHolder(vtaDid);
    return { sender: session, signing };
  },
  fromExtensionPage: isExtensionPagePort,
});

// ── Live traffic ────────────────────────────────────────────────────────────
//
// One subscription per console port, owned here. The port's lifetime is the
// subscription's: the console tab closing disconnects it and the lease is
// released at once, and this document being torn down (normal MV3 operation)
// lets it lapse within one short lease — a closed tab must not hold one of the
// mediator's three per-account slots for long.
//
// Batches arrive as frames *from the mediator* on the session, which
// `onMediatorFrame` delivers without ever touching the inbound pending store:
// they are live-only telemetry the mediator never stores, so there is nothing
// for persist-before-ack to protect.

const MONITOR_LEASE_SECONDS = 60;
/** Renew this long before the lease lapses. */
const MONITOR_RENEW_MARGIN_MS = 20_000;

function isExtensionPagePort(port: chrome.runtime.Port): boolean {
  return isExtensionContextSender(port.sender ?? {});
}

/** A sender inside this extension — an extension page or the service worker —
 *  rather than a content script, which carries our id but a web page's URL. */
function isExtensionContextSender(sender: chrome.runtime.MessageSender): boolean {
  const base = chrome.runtime.getURL("");
  return typeof sender.url === "string" && sender.url.startsWith(base);
}

chrome.runtime.onConnect.addListener((port) => {
  if (port.name !== MEDIATOR_MONITOR_PORT) return;
  if (!isExtensionPagePort(port)) {
    console.warn(`[mediator lens] refusing monitor port from ${port.sender?.url}`);
    port.disconnect();
    return;
  }
  // Registered now, not after the session is up: Chrome does not replay a
  // disconnect to a listener added later, and a console closed during the
  // handshake would otherwise leave a subscription renewing with nobody
  // listening — holding one of the mediator's three slots for as long as this
  // document lives.
  const gone = { closed: false, onClose: [] as Array<() => void> };
  port.onDisconnect.addListener(() => {
    gone.closed = true;
    for (const f of gone.onClose.splice(0)) f();
  });
  const onFirst = (msg: unknown) => {
    port.onMessage.removeListener(onFirst);
    const open = msg as MonitorOpen;
    if (open?.kind !== "open") {
      port.disconnect();
      return;
    }
    void runMonitor(port, open, gone);
  };
  port.onMessage.addListener(onFirst);
});

async function runMonitor(
  port: chrome.runtime.Port,
  open: MonitorOpen,
  gone: { closed: boolean; onClose: Array<() => void> },
): Promise<void> {
  let connected = !gone.closed;
  // Filled in once the session is up; until then a disconnect only marks it.
  let stopNow: ((reason: string) => void) | undefined;
  gone.onClose.push(() => {
    connected = false;
    stopNow?.("the console closed the feed");
  });
  const post = (m: MonitorMessage) => {
    if (!connected) return;
    try {
      port.postMessage(m);
    } catch {
      // A port that cannot be written to has no reader; keeping the
      // subscription would only hold a slot at the mediator for nobody.
      connected = false;
      stopNow?.("the console is no longer listening");
    }
  };

  let session: LensSession;
  try {
    session = await lensSession(open.mediatorDid, open.vtaDid);
  } catch (e) {
    const f = mediatorFailure(e);
    post({ kind: "ended", reason: f.ok ? "" : f.error, ...(!f.ok && f.code ? { code: f.code } : {}) });
    port.disconnect();
    return;
  }
  const { conn, channel, caller } = session;
  const mediatorDid = caller.mediator.did;

  const sequencer = new MonitorSequencer();
  let subscriptionId: string | undefined;
  const early: Record<string, unknown>[] = [];
  let ended = false;
  let renewTimer: ReturnType<typeof setTimeout> | undefined;
  // Batches are verified one at a time, in arrival order, so a slow check on
  // one cannot let the next overtake it and scramble the sequence.
  let chain: Promise<void> = Promise.resolve();

  const deliver = (doc: Record<string, unknown>) => {
    chain = chain.then(async () => {
      const batch = monitorBatchOf(doc);
      if (!batch || batch.subscriptionId !== subscriptionId || ended) return;
      try {
        // A batch is the mediator's signed document like any reply; one that
        // does not verify is not the mediator's account of its traffic.
        await verifyTrustTaskReply(doc, mediatorDid, { proofPurpose: "any" });
      } catch (e) {
        console.warn("[mediator lens] dropped a monitor batch that did not verify:", e);
        return;
      }
      for (const update of sequencer.push(batch)) post({ kind: "update", update });
    });
  };

  const unlisten = conn.onMediatorFrame((message) => {
    if (message.type !== TRUST_TASK_ENVELOPE_TYPE || message.from !== mediatorDid) return;
    const doc = message.body as Record<string, unknown> | undefined;
    if (!doc || !monitorBatchOf(doc)) return;
    // A batch can beat the subscribe reply to us; hold it until we know the id.
    if (subscriptionId === undefined) early.push(doc);
    else deliver(doc);
  });

  const stop = (reason: string, code?: string) => {
    if (ended) return;
    ended = true;
    if (renewTimer) clearTimeout(renewTimer);
    unlisten();
    post({ kind: "ended", reason, ...(code ? { code } : {}) });
    if (subscriptionId && conn.isOpen) {
      // Best effort: a lease that is not released lapses on its own.
      void monitorUnsubscribe(channel, caller, subscriptionId).catch(() => undefined);
    }
    if (connected) {
      connected = false;
      port.disconnect();
    }
  };
  stopNow = stop;
  if (!connected) {
    stop("the console closed the feed");
    return;
  }

  const scheduleRenew = (expiresAt: string) => {
    if (ended) return;
    const lapse = Date.parse(expiresAt);
    const wait = Number.isFinite(lapse)
      ? Math.max(5_000, lapse - Date.now() - MONITOR_RENEW_MARGIN_MS)
      : (MONITOR_LEASE_SECONDS * 1000) / 2;
    renewTimer = setTimeout(() => void renew(), wait);
  };
  const renew = async () => {
    if (ended || !subscriptionId) return;
    // Batches ride this socket. If it dropped, a renewal on a fresh one would
    // keep a lease alive whose batches go somewhere nobody is listening.
    if (!conn.isOpen) return stop("the session with the mediator dropped");
    try {
      const g = await monitorSubscribe(channel, caller, {
        subscriptionId,
        leaseSeconds: MONITOR_LEASE_SECONDS,
      });
      scheduleRenew(g.expiresAt);
    } catch (e) {
      const f = mediatorFailure(e);
      stop(`the lease could not be renewed: ${f.ok ? "" : f.error}`, f.ok ? undefined : f.code);
    }
  };

  try {
    const grant = await monitorSubscribe(channel, caller, {
      ...(open.filter ? { filter: open.filter as MonitorFilter } : {}),
      leaseSeconds: MONITOR_LEASE_SECONDS,
    });
    subscriptionId = grant.subscriptionId;
    if (ended) {
      void monitorUnsubscribe(channel, caller, grant.subscriptionId).catch(() => undefined);
      return;
    }
    post({
      kind: "granted",
      subscriptionId: grant.subscriptionId,
      filter: grant.filter as Record<string, unknown>,
      expiresAt: grant.expiresAt,
    });
    for (const doc of early.splice(0)) deliver(doc);
    scheduleRenew(grant.expiresAt);
  } catch (e) {
    const f = mediatorFailure(e);
    stop(f.ok ? "subscription refused" : f.error, f.ok ? undefined : f.code);
  }
}

// ─── Approver identity (Phase 2): a second, biometric-gated inbox ───
//
// The approver is a DID distinct from the worker, and the mediator routes
// inbound by the authenticating DID — so the approver must maintain its OWN
// authenticated session to receive `task-consent/request`s addressed to it.
// Establishing that session needs the approver signing key, so it is unlocked
// once per session by a biometric (`doUnlockApprover`), held in memory (never
// persisted), and used to (a) authenticate the inbox and (b) sign decisions.
// Each approval additionally requires a fresh, payload-bound biometric in the
// popup before the decision is signed.
//
// Kept as a PARALLEL pool keyed distinctly from the worker's, so it can never
// disturb the working worker inbound path.
const approverIdentities = new Map<string, ApproverIdentityResult>();
const approverPool = new Map<string, Promise<MediatorConnection>>();
// The approver inbox needs the same re-arming backoff as the worker inbox, and
// for a sharper reason: this is the session that receives
// `task-consent/request`, so a dead approver listener means gated actions never
// get their human check (R1.5, R7.2).
//
// Uses the tested `ReconnectScheduler` from core rather than a second
// hand-rolled loop. The worker path above deliberately keeps its own copy for
// now — this pool is documented as parallel and isolated so it "can never
// disturb the working worker inbound path", and unifying them is a change to
// that path, not to this one. It can adopt this scheduler separately.
const approverReconnect = new ReconnectScheduler({
  baseMs: INBOUND_RECONNECT_BASE_MS,
  maxMs: INBOUND_RECONNECT_MAX_MS,
  attempt: (vtaDid) => startApprover(vtaDid),
  // A deliberate lock clears the held identity and must not be undone by a
  // retry that was already in flight.
  shouldRetry: (vtaDid) => approverIdentities.has(vtaDid),
});

function approverPoolKey(mediatorDid: string, vtaDid: string): string {
  return `approver:${poolKey(mediatorDid, vtaDid)}`;
}

/** Unlock the approver for `vtaDid` from a popup-derived PRF output, hold its
 *  identity in memory for the session, and bring up its inbox. */
/**
 * Whether the approver exists and whether it is actually listening.
 *
 * Both halves are read live. "Minted" comes from storage; "running" is
 * in-memory state that MV3 discards whenever it evicts the offscreen
 * document, so a UI that remembered it would keep claiming an approver was up
 * long after its session died — the failure mode being an approval request
 * nobody ever sees.
 */
async function doApproverState(
  vtaDid: string,
): Promise<{ minted: boolean; running: boolean; approverDid?: string }> {
  const did = await approverDid(new IndexedDBKVStore(), vtaDid);
  if (!did) return { minted: false, running: false };

  // Loaded identity alone is not enough: the inbox session is what receives
  // requests, so an open connection is the thing worth reporting.
  const mediatorDid = await inboxMediatorFor(vtaDid);
  // Minted but with nowhere to listen: report it as not running rather than
  // inventing a mediator to key the pool by.
  if (!mediatorDid) return { minted: true, running: false, approverDid: did };
  const pending = approverPool.get(approverPoolKey(mediatorDid, vtaDid));
  const conn = pending ? await pending.catch(() => null) : null;
  const running = approverIdentities.has(vtaDid) && Boolean(conn?.isOpen);

  return { minted: true, running, approverDid: did };
}

async function doUnlockApprover(
  prfOutput: Uint8Array,
  vtaDid: string,
): Promise<{ approverDid: string }> {
  const approver = await loadApproverIdentity(new IndexedDBKVStore(), {
    vtaDid,
    secretWrap: new ApproverPrfSecretWrap(prfOutput),
  });
  if (!approver) {
    throw new Error(`no approver identity minted for ${vtaDid}`);
  }
  approverIdentities.set(vtaDid, approver);
  // A deliberate unlock is a fresh start: drop any backoff left over from an
  // earlier outage so this attempt isn't queued behind a grown delay.
  approverReconnect.clear(vtaDid);
  await getApproverWarmSession(vtaDid);
  return { approverDid: approver.did };
}

async function getApproverWarmSession(vtaDid: string): Promise<MediatorConnection> {
  const mediatorDid = await requireInboxMediator(vtaDid);
  const key = approverPoolKey(mediatorDid, vtaDid);
  const existing = approverPool.get(key);
  if (existing) {
    const conn = await existing.catch(() => null);
    if (conn && conn.isOpen) return conn;
    approverPool.delete(key);
  }
  const pending = createApproverWarmSession(vtaDid).catch((err: unknown) => {
    approverPool.delete(key);
    throw err;
  });
  approverPool.set(key, pending);
  return pending;
}

async function createApproverWarmSession(vtaDid: string): Promise<MediatorConnection> {
  const approver = approverIdentities.get(vtaDid);
  if (!approver) throw new Error(`approver for ${vtaDid} is locked`);
  const mediatorDid = await requireInboxMediator(vtaDid);
  const key = approverPoolKey(mediatorDid, vtaDid);
  let self: MediatorConnection | undefined;
  const conn = await connectMediatorSession({
    holder: approver.identity,
    mediatorDid,
    netPolicy: walletNetPolicy(),
    vtaDid: approver.identity.did,
    onClose: () => {
      // Same rule as the holder pool: a replaced connection closing is the
      // mediator making room for its replacement, not a drop.
      const entry = approverPool.get(key);
      void isSuperseded(entry, () => self).then((superseded) => {
        if (superseded) return;
        if (approverPool.get(key) === entry) approverPool.delete(key);
        // Re-arm only while the approver is still unlocked — a deliberate lock
        // clears the held identity and must not resurrect the session.
        if (approverIdentities.has(vtaDid)) approverReconnect.schedule(vtaDid);
      });
    },
  });
  self = conn;
  // Inbound on the approver session is handled as the approver (its identity +
  // signing), with `isApprover` so the popup demands the per-decision biometric.
  conn.onInboundTsp((bytes) =>
    onInboundTspFrame(conn, approver.identity, approver.signing, vtaDid, bytes, true),
  );
  conn.onInbound((message, _thid, sender) =>
    onInboundMessage(conn, approver.identity, approver.signing, vtaDid, message, sender.did, true),
  );
  console.info("[pnm approver] inbox listening as", approver.did);
  return conn;
}

/** Bring the approver inbox up for `vtaDid`, reporting success as a boolean
 *  rather than throwing.
 *
 *  Mirrors `startInbound`: every failure mode — mediator down, DNS, auth
 *  rejection, the identity having been locked mid-flight — has to become
 *  `false` so the retry loop can re-arm on it. A throw here would escape the
 *  timer callback and kill the loop, which is how the previous
 *  `.catch(() => undefined)` retry silently gave up for good. */
async function startApprover(vtaDid: string): Promise<boolean> {
  if (!approverIdentities.has(vtaDid)) return false; // locked — do not resurrect
  try {
    await getApproverWarmSession(vtaDid);
    return true;
  } catch (err) {
    console.warn("[pnm approver] inbox connect failed for", vtaDid, err);
    return false;
  }
}

/** Drop every held approver identity + close its sessions (operator lock). */
function lockApprovers(): void {
  approverIdentities.clear();
  // Cancel pending retries too. `shouldRetry` already stops a fired timer from
  // reconnecting, but leaving them armed means a lock-then-unlock inherits a
  // stale, already-grown delay.
  approverReconnect.clearAll();
  for (const [key, pending] of approverPool) {
    void pending.then((c) => c.close?.()).catch(() => undefined);
    approverPool.delete(key);
  }
}

/** Ensure the warm session to this agent's inbox relay is live for
 *  a single holder identity (one VTA). Idempotent. Used by the
 *  re-arm-on-drop path in `createWarmSession.onClose` and by
 *  `reconcileInbound` for each VTA in the desired set.
 *
 *  Failure modes — `loadHolder` throwing `WalletLockedError` when the
 *  holder is encrypted but the cache is empty (cold-start before
 *  unlock) — are logged but not propagated. The next unlock + a
 *  subsequent reconcile will pick up the missed listener. */
async function startInbound(vtaDid: string): Promise<boolean> {
  try {
    const mediatorDid = await requireInboxMediator(vtaDid);
    await getWarmSession(mediatorDid, vtaDid);
    console.info(
      "[pnm inbound] listening for confirm requests via",
      mediatorDid,
      "as",
      vtaDid,
    );
    // The holder is unlocked and the agent reachable: the moment to make
    // sure this browser is registered as a device there (once per holder).
    enrolDeviceInBackground(vtaDid);
    return true;
  } catch (e) {
    console.error("[pnm inbound] failed to start inbound session:", e);
    return false;
  }
}

/** Schedule (or leave pending) an inbound reconnect for `vtaDid` with
 *  exponential backoff. Idempotent per VTA: if a retry is already queued it's
 *  left as-is, so a burst of `onClose`/reconcile calls can't stack timers. Each
 *  attempt that fails to bring the session up doubles the delay (capped at
 *  `INBOUND_RECONNECT_MAX_MS`) and reschedules; a success clears the state via
 *  `clearInboundBackoff`. This is the piece that keeps a listener recovering
 *  across a mediator outage of any length (R1.5). */
function scheduleInboundReconnect(vtaDid: string): void {
  const state = inboundBackoff.get(vtaDid) ?? {
    delayMs: INBOUND_RECONNECT_BASE_MS,
    timer: undefined,
  };
  if (state.timer) return; // a retry is already queued for this VTA
  state.timer = setTimeout(() => {
    state.timer = undefined;
    void startInbound(vtaDid).then((ok) => {
      if (ok) {
        clearInboundBackoff(vtaDid);
        return;
      }
      // Don't resurrect a backoff that was cancelled while this attempt was
      // in flight (e.g. the VTA was forgotten by a concurrent reconcile).
      if (inboundBackoff.get(vtaDid) !== state) return;
      state.delayMs = Math.min(state.delayMs * 2, INBOUND_RECONNECT_MAX_MS);
      scheduleInboundReconnect(vtaDid);
    });
  }, state.delayMs);
  inboundBackoff.set(vtaDid, state);
}

/** Cancel any pending inbound reconnect for `vtaDid` and reset its backoff.
 *  Called on a successful (re)connect and when a VTA is forgotten. */
function clearInboundBackoff(vtaDid: string): void {
  const state = inboundBackoff.get(vtaDid);
  if (state?.timer) clearTimeout(state.timer);
  inboundBackoff.delete(vtaDid);
}

/** Multi-VTA inbound reconcile: ensure the wallet has one warm inbox
 *  session per VTA in `vtaDids`, and close any existing inbound
 *  sessions whose `vtaDid` is no longer in the desired set. Called on
 *  service-worker boot AND whenever the operator adds / forgets a VTA
 *  (chrome.storage watcher in background).
 *
 *  Multi-VTA invariant: each holder DID needs its own authenticated
 *  channel with the mediator (the mediator routes inbound messages by
 *  the recipient holder's DID, which is bound to the session's
 *  authenticating identity). One mediator can host many holder
 *  sessions concurrently. */
async function reconcileInbound(vtaDids: readonly string[]): Promise<void> {
  const inboxes = await allInboxes();
  const wanted = new Set(vtaDids);

  // One session per (agent, that agent's relay). Concurrent across agents;
  // individual failures stay contained (loadHolder throws for a locked
  // wallet, one relay may be down) so the rest still come up. An agent that
  // fails to come up goes on the backoff retry loop rather than being left
  // dead; one that comes up clears any prior backoff. `startInbound` never
  // throws, so `Promise.all` is safe.
  //
  // An agent with no relay is NOT put on backoff: backoff exists to outlast an
  // outage, and retrying cannot fill in a setting. It would log the same
  // failure forever at a growing interval and bury the one line saying what is
  // actually wrong. Writing the inbox (onboarding, the boot adopt, or Setup →
  // Message routing) re-runs this.
  const unreachable: string[] = [];
  await Promise.all(
    vtaDids.map(async (vtaDid) => {
      if (!inboxes.has(vtaDid)) {
        unreachable.push(vtaDid);
        return;
      }
      if (await startInbound(vtaDid)) clearInboundBackoff(vtaDid);
      else scheduleInboundReconnect(vtaDid);
    }),
  );
  if (unreachable.length > 0) {
    console.warn(
      "[pnm inbound] no inbox relay configured for",
      unreachable.join(", "),
      "— those agents cannot reach this wallet.",
    );
  }

  // Re-drive anything interrupted before it concluded. Done after the
  // sessions are up, because finishing an interaction means sending a signed
  // decision back over one.
  void drainPendingInbound(vtaDids);
  // And drop an onboarding ephemeral nobody finished (reading expires it).
  void readPendingOnboard(new IndexedDBKVStore()).catch(() => undefined);

  // Close extras: any pool entry that is an INBOX session — its mediator is
  // the one its own agent's inbox names — whose vtaDid is no longer wanted
  // (operator forgot it). The pool also holds outbound sessions to other
  // mediators; the pair check leaves those alone. Matching the pair rather
  // than one wallet-wide DID matters now that each agent has its own relay:
  // the same mediator can be one agent's inbox and another's outbound hop.
  for (const [key, sessionPromise] of warmPool) {
    const parsed = parsePoolKey(key);
    if (inboxes.get(parsed.vtaDid) !== parsed.mediatorDid) continue; // outbound; leave it
    if (wanted.has(parsed.vtaDid)) continue; // still wanted
    // No longer wanted. Cancel any pending reconnect for this holder
    // first, so a backoff timer that fired between drop and reconcile
    // can't resurrect a forgotten VTA's listener. Then drop the pool
    // entry so a race that calls getWarmSession during close doesn't
    // reuse this conn.
    clearInboundBackoff(parsed.vtaDid);
    warmPool.delete(key);
    mediatorState.set(key, "closed");
    void sessionPromise.then(
      (conn) => conn.close(),
      () => undefined, // already failed → nothing to close
    );
    // Drop the inbox record only now, and only here. Deleting it where the
    // operator forgets the agent would run BEFORE this reconcile, leaving the
    // session unrecognisable as an inbox and therefore open forever. Closing
    // first and forgetting second keeps the two in step.
    void forgetInbox(parsed.vtaDid);
    console.info("[pnm inbound] closed listener for forgotten VTA", parsed.vtaDid);
  }
}

/**
 * Re-drive inbound messages that were persisted but never concluded.
 *
 * These are the R1.6 recovery cases: the message was durably recorded (so the
 * ack was safe to send), a prompt may well have been raised, and then the
 * offscreen document or worker went away before the user answered. The
 * mediator has long since dropped its copy, so this store is the only route
 * back to that consent request.
 *
 * Skips silently — leaving the record in place — for anything it cannot
 * currently act on: a VTA the operator has since forgotten, or an approver
 * inbox that is locked. A locked approver is not a failure, it is a user who
 * has not unlocked yet, and the record will be drained after they do.
 */
async function drainPendingInbound(vtaDids: readonly string[]): Promise<void> {
  const store = new IndexedDBKVStore();
  const pending = await listPendingInbound(store).catch((err: unknown) => {
    console.warn("[pnm inbound] could not read pending inbound", err);
    return [];
  });
  if (pending.length === 0) return;

  const wanted = new Set(vtaDids);
  for (const entry of pending) {
    if (!wanted.has(entry.vtaDid)) continue; // VTA no longer configured
    try {
      if (entry.isApprover) {
        const approver = approverIdentities.get(entry.vtaDid);
        if (!approver) continue; // locked — retry after the next unlock
        const conn = await getApproverWarmSession(entry.vtaDid);
        console.info("[pnm inbound] re-driving interrupted approver message", entry.id);
        await handleInbound(
          conn,
          approver.identity,
          approver.signing,
          entry.vtaDid,
          entry.message,
          entry.senderDid,
          true,
          true,
        );
      } else {
        const mediatorDid = await requireInboxMediator(entry.vtaDid);
        const conn = await getWarmSession(mediatorDid, entry.vtaDid);
        const { identity, signing } = await loadHolder(entry.vtaDid);
        console.info("[pnm inbound] re-driving interrupted message", entry.id);
        await handleInbound(
          conn,
          identity,
          signing,
          entry.vtaDid,
          entry.message,
          entry.senderDid,
          false,
          true,
        );
      }
    } catch (err) {
      // Leave the record: better a retry next boot than a dropped consent.
      console.warn("[pnm inbound] could not re-drive pending message", entry.id, err);
    }
  }
}

/**
 * The `onInbound` handler proper: durably record the message, then let the
 * interaction run on its own.
 *
 * The transport (vti-didcomm-js >=0.6.2) delivers first and acks once this
 * promise settles, and the ack is what makes the mediator delete its queued
 * copy. So the awaited part is the PERSIST and nothing else (R1.6).
 *
 * What must NOT be awaited here is `handleInbound`, which blocks on a human
 * decision. Holding the ack for the length of a consent prompt would leave the
 * message un-acked for minutes and the mediator redelivering it throughout.
 * Persist (fast, durable) → resolve → ack; prompt (slow) → afterwards.
 *
 * On a failed persist we still dispatch — the message is in memory and the
 * user may be able to act on it now — and then rethrow.
 *
 * Be clear about what the rethrow buys today: **nothing.** vti-didcomm-js
 * 0.6.2 wraps the listener in a bare `catch {}` inside `_deliver` and acks
 * regardless, so a rejection here is swallowed and the message is lost anyway.
 * It is rethrown because that is the correct signal — a consumer that could
 * not make the message durable has not taken delivery of it — and because a
 * library that later honours it would suppress the ack and let the mediator
 * redeliver, which `dedup.ts` already makes safe. Until then this window is a
 * known, narrow gap: see `inbound.ack-ordering.mjs`, which pins the current
 * behaviour so a fix upstream shows up as a failing test rather than a
 * silent change.
 */
/**
 * Verify an inbound TSP frame and hand it to the same pipeline DIDComm uses.
 *
 * Everything security-bearing downstream reads the Trust-Task **document** —
 * the proof check, the enrolled-executor check, the §7.2 item 11 dedup claim —
 * so the two transports converge the moment the document is in hand. What this
 * adds is the part only TSP needs: the frame arrives sealed, naming its sender
 * in cleartext, and `unpackInboundTsp` turns that claim into a proven identity
 * or refuses.
 *
 * A refusal throws, which withholds the mediator's ack (vti-didcomm-js
 * >=0.7.0) and leaves the frame queued for redelivery. That is the right
 * outcome for a transient failure — a DID document that would not resolve, say
 * — and harmless for a permanent one: an unverifiable frame is refused again on
 * every redelivery and never reaches a human either way.
 */
async function onInboundTspFrame(
  conn: MediatorConnection,
  identity: Identity,
  signing: SigningIdentity,
  vtaDid: string,
  bytes: Uint8Array,
  isApprover: boolean,
): Promise<void> {
  let message;
  try {
    message = await unpackInboundTsp(bytes, {
      holder: tspHolderIdentityFromSecret(identity.did, signing.privateKey),
      // Despite the name this resolves any DID, which is what an inbound
      // sender needs: an enrolled executor may be this device's VTA or an
      // operator-enrolled control plane. Whether the sender is one we accept
      // is decided downstream, on the document's proof — not here, and not on
      // the strength of the transport.
      //
      // The **cached** form, because this runs serially per frame on the socket
      // that also carries replies: an uncached resolution here is up to two
      // network round-trips per inbound frame, and a redelivery burst starves
      // an in-flight request into a hard TSP timeout. See
      // `resolveVtaTspEndpointCached`.
      resolveSender: resolveVtaTspEndpointCached,
    });
  } catch (err) {
    // Logged, not swallowed: a frame that repeatedly fails to verify is a
    // routing or enrolment problem someone has to see, and the silent-drop
    // version of this is precisely the failure mode that made an un-prompted
    // consent indistinguishable from one that never arrived.
    console.warn(
      "[pnm inbound] refusing inbound TSP frame:",
      err instanceof Error ? err.message : String(err),
    );
    throw err;
  }
  // A relationship control frame no request was waiting for. Applied to the
  // shared relationship record and then acknowledged by returning: it carries
  // no consent request, so there is nothing for persist-before-ack to hold, and
  // refusing it is what had the mediator redeliver it on every reconnect.
  if (isInboundTspControl(message)) {
    const outcome = await applyInboundControl(
      tspRelationships,
      identity.did,
      message.from,
      message.control,
    );
    if (outcome.kind === "ignored") {
      console.info("[pnm tsp] ignored a relationship message from", message.from, "—", outcome.reason);
    } else if (outcome.kind === "adopted") {
      console.info("[pnm tsp] relationship with", message.from, "accepted after the handshake stopped waiting");
    } else {
      // §7.3 owes an answering cancellation when both halves were held. Not
      // sent: the peer has already forgotten the relationship, and the next
      // request re-invites.
      console.info(
        "[pnm tsp] relationship with", message.from, "cancelled by the peer",
        outcome.reply ? "(answering cancellation not sent)" : "",
      );
    }
    return;
  }
  // `message.from` here is the sender `unpackInboundTsp` proved, not a claim.
  await onInboundMessage(conn, identity, signing, vtaDid, message, message.from, isApprover);
}

async function onInboundMessage(
  conn: MediatorConnection,
  identity: Identity,
  signing: SigningIdentity,
  vtaDid: string,
  message: Record<string, unknown>,
  // Who the transport authenticated as the sender: the authcrypt `skid`'s DID
  // (DIDComm) or the proven VID (TSP). Carried beside the message, and
  // persisted with it, because the message's own `from` is sender-written.
  senderDid: string,
  isApprover = false,
): Promise<void> {
  const id = typeof message.id === "string" ? message.id : undefined;
  // First thing, before any handling can drop it. Two inboxes run in parallel
  // (worker + approver) and the mediator routes by the authenticating DID, so
  // "did anything arrive, on which inbox, addressed to whom" was previously
  // unanswerable from the console — a request delivered to the worker session
  // and a request never sent at all produced identical output: none.
  //
  // `to` is logged because that is the field that distinguishes them: a
  // `task-consent/request` is addressed to the approver DID, and seeing it
  // arrive on the worker inbox would be a routing bug rather than a missing
  // message.
  console.info(
    "[pnm inbound] received",
    isApprover ? "(approver inbox)" : "(worker inbox)",
    "type=", message.type,
    "id=", id ?? "(none)",
    "sender=", senderDid,
    "to=", message.to,
  );
  let persistError: unknown;
  if (id) {
    try {
      await putPendingInbound(new IndexedDBKVStore(), {
        id,
        message,
        senderDid,
        vtaDid,
        isApprover,
      });
    } catch (err) {
      persistError = err;
      console.error(
        "[pnm inbound] FAILED to durably record inbound message — it cannot be " +
          "recovered if this document is torn down before the user decides",
        id,
        err,
      );
    }
  }
  // Deliberately not awaited — see above.
  void handleInbound(conn, identity, signing, vtaDid, message, senderDid, isApprover);
  if (persistError) throw persistError;
}

/**
 * Run an inbound message to conclusion, then release its pending record.
 *
 * The record is dropped in a `finally` — i.e. when the interaction genuinely
 * ends, whether that is a decision sent, a refusal, or an unrecognised message
 * ignored. It is emphatically NOT dropped when the prompt merely opens: the
 * window this store covers is exactly the one where a prompt is open and the
 * worker dies before the user answers.
 */
async function handleInbound(
  conn: MediatorConnection,
  identity: Identity,
  signing: SigningIdentity,
  vtaDid: string,
  message: Record<string, unknown>,
  senderDid: string,
  isApprover = false,
  fromDrain = false,
): Promise<void> {
  try {
    await dispatchInbound(conn, identity, signing, vtaDid, message, senderDid, isApprover, fromDrain);
  } catch (err) {
    // There was no catch here, and the call site is `void handleInbound(...)`.
    // So anything dispatch threw — rather than returned as a refusal — became an
    // unhandled rejection: no log from this file, no prompt, no decision sent
    // back to the executor, and the message already acked to the mediator so its
    // queued copy was gone.
    //
    // That is indistinguishable from a request that never arrived, and it is
    // what it looked like: `[pnm inbound] received` followed by silence, while
    // the same request dispatched by hand from the console prompted correctly.
    // Every deliberate refusal in `dispatchInbound` logs and returns; only a
    // *thrown* error could vanish, and nothing was watching for one.
    console.error(
      "[pnm inbound] handling threw — no prompt was raised for this message:",
      typeof message.type === "string" ? message.type : "(no type)",
      typeof message.id === "string" ? message.id : "(no id)",
      err,
    );
  } finally {
    const id = typeof message.id === "string" ? message.id : undefined;
    if (id) {
      await removePendingInbound(new IndexedDBKVStore(), { vtaDid, senderDid, id }).catch((err: unknown) => {
        // A failed cleanup is not worth failing the interaction over; the
        // record is bounded and the worst case is one redundant re-drive.
        console.warn("[pnm inbound] could not clear pending record", id, err);
      });
    }
  }
}

async function dispatchInbound(
  conn: MediatorConnection,
  identity: Identity,
  signing: SigningIdentity,
  vtaDid: string,
  message: Record<string, unknown>,
  // The transport-authenticated sender (see `onInboundMessage`).
  senderDid: string,
  // True when this is the approver's own inbox session: the decision is signed
  // as the approver, and the popup demands a per-decision biometric.
  isApprover = false,
  // Set on the startup drain: this message was already persisted (and possibly
  // already prompted for) before the worker died. The dedup check must be
  // bypassed, or recovery would skip precisely the interrupted interaction it
  // exists to finish.
  fromDrain = false,
): Promise<void> {
  // A grant is ready: the VTA tells the requester an approval landed, so the
  // page can re-submit the instant it happens rather than poll. Non-load-bearing
  // — accepted only from our enrolled VTA, carries no secret, and the page
  // re-checks the digest against its outstanding approval before acting — so we
  // just relay it to the background, which broadcasts it as a page event.
  const granted = parseTaskConsentGranted(message, vtaDid, senderDid);
  if (granted) {
    void chrome.runtime.sendMessage({
      type: RUNTIME_EMIT_WALLET_EVENT,
      event: "consentgranted",
      detail: { payloadDigest: granted.payloadDigest },
    });
    return;
  }

  // A room watched through this VTA moved (`rooms/keys/changed/0.1`). Accepted
  // only from our own VTA as the transport proved it, and only when the payload
  // is the closed schema's; the console that armed the watch decides whether it
  // is one it armed, and reads the room if so. One-way and content-free, so
  // nothing is answered, kept or shown on the strength of it here.
  const changed = parseRoomsKeysChanged(message, vtaDid, senderDid);
  if (changed) {
    const out: RuntimeRoomsKeysChanged = {
      type: RUNTIME_ROOMS_KEYS_CHANGED,
      vtaDid,
      signal: {
        roomId: changed.roomId,
        member: changed.member,
        host: changed.host,
        latestVersion: changed.latestVersion,
      },
    };
    // No console open is the common case: the signal is then dropped, and the
    // next reading of the room recovers anything it said (rooms/keys/changed/0.1
    // producer item 4: a lost signal costs nothing reading cannot recover).
    chrome.runtime.sendMessage(out).catch(() => undefined);
    return;
  }

  // The executor's answer to a decision this device already sent — accepted, or
  // refused with a reason. Checked before the request parser because it is a
  // reply on the same envelope type, and `parseTaskConsentRequest` can only
  // report it as `not-a-task-consent-request`, which is the one reason a caller
  // is allowed to ignore. That is exactly how a refused approval used to vanish.
  if (await handleTaskConsentOutcome(vtaDid, message, senderDid)) {
    return;
  }

  // Task-execution consent, first — it is the one inbound an *executor itself*
  // sends, and it is the one whose content a human will act on.
  //
  // `parseTaskConsentRequest` verifies the Data-Integrity proof and that the
  // signer is an executor this device is enrolled with (its own VTA(s), plus
  // any operator-enrolled executors such as a DID-hosting control plane)
  // *before* returning anything. Nothing is shown to a user on the strength of
  // the transport alone: a mediator delivers what it is given, and the effects
  // a person reads are the basis of an authorization, so they must be
  // attributable to the executor that authored them.
  const consent = await parseTaskConsentRequest(message, {
    enrolledExecutorDids: await enrolledExecutorDids(vtaDid),
    holderDid: signing.did,
  });
  if (consent.ok) {
    await handleTaskConsent(conn, identity, signing, consent.parsed, message, isApprover);
    return;
  }
  if (consent.reason !== "not-a-task-consent-request") {
    // It *claimed* to be a task-consent request and failed a check. Log it and
    // drop it — emphatically do not fall through to a prompt.
    console.warn(
      "[pnm inbound] refusing task-consent request:",
      consent.reason,
      consent.detail ?? "",
    );
    return;
  }

  // Anything else is ignored. This used to fall through to the
  // `confirm/request/0.1` family; that fallback was removed deliberately when
  // the family was retired ecosystem-wide (the registry marks it supersededBy
  // task-consent) — a retired, RP-authored prompt path is exactly the thing an
  // attacker would reach for once the strict path shuts them out.
}

/**
 * A verified `task-consent/request` from an enrolled executor: ask the human,
 * sign their answer, send it back to the executor that asked.
 */
async function handleTaskConsent(
  conn: MediatorConnection,
  identity: Parameters<typeof buildTaskConsentDecision>[0]["holder"],
  signing: Parameters<typeof buildTaskConsentDecision>[0]["signing"],
  parsed: ParsedTaskConsentRequest,
  message: Record<string, unknown>,
  isApprover = false,
): Promise<void> {
  // De-dup before prompting: the mediator replays un-acked messages on every
  // reconnect and the MV3 worker respawns often, so without this a single
  // pending consent would pop a fresh prompt each time — training the user to
  // dismiss it, which is precisely how consent surfaces are defeated.
  //
  // Claimed on the **Trust-Task document** — the envelope's `body` — not on
  // `message.id`. SPEC §7.2 item 11 says transport message identifiers MUST
  // NOT substitute for the document `id`, and a mediator is free to redeliver
  // under a fresh transport id: keying on that let the same consent request
  // through as new. The document also carries the digest that separates the
  // retry we must absorb from the conflict we must refuse.
  const claim = await claimInboundDocument(new IndexedDBKVStore(), message.body);
  if (claim === "duplicate") {
    console.info("[pnm inbound] skipping replayed task-consent:", message.id);
    return;
  }
  if (claim === "conflict") {
    // Same document id, different document. §7.2 item 11 requires this be
    // refused rather than absorbed, and it must NOT reach a prompt: the human
    // would be shown one set of effects under an id whose already-recorded
    // decision belongs to another. Nothing signs or answers it — the requester
    // sees no decision, which is the correct outcome for a document this
    // device is not entitled to act on.
    console.warn(
      "[pnm inbound] refusing task-consent: idConflict — document id already claimed by different content:",
      message.id,
    );
    return;
  }

  // Cross-path de-dup: if the same change also reached the co-located approver
  // by local relay, one popup is enough — the other path is already prompting.
  if (activeConsentDigests.has(parsed.request.payloadDigest)) {
    console.info("[pnm inbound] task-consent already prompting for this digest; skipping");
    return;
  }
  activeConsentDigests.add(parsed.request.payloadDigest);

  // Open a port to the background BEFORE asking, and hold it for the whole
  // interaction. `chrome.runtime.sendMessage` from an offscreen document does
  // not dependably start a terminated MV3 service worker — the send resolves
  // nowhere, nothing throws, and this await hangs forever. That is how a
  // verified, de-duplicated, mediator-acked consent request went missing with
  // no prompt and no error, while the same message sent by hand from this
  // console (worker already awake) prompted correctly.
  //
  // `connect` does start the worker, and an open port keeps it alive — which
  // also covers the decision itself: the prompt awaits a human, far past the
  // ~30s idle teardown that would otherwise discard the resolver held in the
  // worker's memory.
  //
  // Disconnected in `finally` so an answered, denied or failed prompt does not
  // leave the worker pinned awake.
  const keepAlive = chrome.runtime.connect({ name: CONSENT_KEEPALIVE_PORT });
  try {
    const result = (await chrome.runtime.sendMessage({
      type: RUNTIME_TASK_CONSENT,
      request: parsed.request,
      // Approver session → the popup requires a per-decision biometric bound to
      // this payloadDigest before it returns an approval.
      approver: isApprover,
    })) as { approved?: boolean } | undefined;

    // Anything other than an explicit approval is a denial. A closed window, a
    // dropped message, a background worker that died mid-prompt — none of them
    // are assent, and the wire form is an enum so that none of them can be
    // mistaken for it.
    const decision = result?.approved === true ? "approve" : "deny";

    // The decision goes back to the executor whose proof we verified — for the
    // classic flow that is this device's VTA; for an enrolled control plane it
    // is the control plane itself. `parsed.executorDid` is the proven signer,
    // never a value the transport claimed.
    const vta = await resolveKeyAgreement(parsed.executorDid);
    const outer = await buildTaskConsentDecision({
      holder: identity,
      signing,
      vta,
      mediator: conn.mediator,
      decision,
      // Echoed verbatim from the request we verified. Never recomputed here:
      // this device does not hold the payload, and a digest it derived from
      // anything handed to it would bind the approval to that, not to what the
      // VTA is about to run.
      challenge: parsed.request.challenge,
      payloadDigest: parsed.request.payloadDigest,
      thid: parsed.thid,
    });
    conn.send(outer.packed);
    // Remember what we sent, so the executor's answer can be matched to it.
    // Sending is not the end of the ceremony — a refusal means the human agreed
    // to a change that did not happen, and they have to be told which one.
    recordDecisionSent(outer.id, {
      executorDid: parsed.executorDid,
      payloadDigest: parsed.request.payloadDigest,
      decision,
      taskType: parsed.request.taskType,
      sentAt: Date.now(),
    });
    console.info(
      "[pnm inbound] task-consent decision sent:",
      decision,
      "awaiting the executor's answer on thid",
      outer.id,
    );
  } catch (e) {
    console.error("[pnm inbound] task-consent handling failed:", e);
  } finally {
    keepAlive.disconnect();
    activeConsentDigests.delete(parsed.request.payloadDigest);
  }
}

async function doRestLogin(
  req: OffscreenRestLoginRequest,
): Promise<RuntimeLoginResponse> {
  // Runs here rather than in background because the holder's signing key only
  // lives unwrapped in this document (the PRF AES cache is module-scoped), and
  // `loadHolder` from background throws `WalletLockedError` on an encrypted
  // wallet.
  const sw = createStopwatch();
  const { identity, signing } = await loadHolder(req.vtaDid);
  sw.mark("load holder");

  // Which identity signs in was decided in the background, where the vault and
  // the operator's choice live. The holder signs with a key this document
  // holds. A persona signs through the VTA, the only place its key exists.
  const documentSigner = req.entryId
    ? await personaTaskSigner(req.vtaDid, req.restBaseUrl, req.entryId)
    : undefined;

  // `auth/challenge` then `auth/authenticate/0.3`, as Trust Tasks, to the RP
  // this origin is pinned to. `rpHttpsSender` refuses a document addressed to
  // anyone else and any reply the RP did not sign.
  const sender = rpHttpsSender({
    baseUrl: req.params.baseUrl,
    rpDid: req.params.rpDid,
    signing: documentSigner ?? signing,
    allowLoopback: isDevBuild(),
  });
  const rpSession = await loginViaTrustTask({
    sender,
    holder: identity,
    service: { did: req.params.rpDid },
    ...(documentSigner ? { subject: documentSigner.did } : {}),
    // Validated as a did:key in the background, before the prompt, and
    // checked again by `loginViaTrustTask` before the subject signs it.
    ...(req.params.sessionKey !== undefined ? { sessionKey: req.params.sessionKey } : {}),
  });
  sw.mark("authenticate (trust-task)");
  return {
    ok: true,
    result: {
      accessToken: rpSession.accessToken,
      refreshToken: rpSession.refreshToken ?? "",
      sessionId: rpSession.sessionId,
      // The DID the RP actually authenticated, not the wallet's own. Reporting
      // `signing.did` for a persona login would tell the page it is talking to
      // an identity that never signed anything in this flow.
      holderDid: documentSigner?.did ?? signing.did,
      ...(rpSession.sessionKey !== undefined ? { sessionKey: rpSession.sessionKey } : {}),
      timings: sw.marks,
    },
  };
}

/** A {@link TaskSigner} for a vault entry's persona, plus the VTA session it
 *  signs through. The persona DID is read from the entry rather than assumed.
 *  `principalDid` is maintainer-derived, so an entry whose secret was rotated
 *  at the VTA signs as something the wallet never chose, and the RP checks the
 *  signer against the challenge subject. */
async function personaTaskSigner(
  vtaDid: string,
  restBaseUrl: string | undefined,
  entryId: string,
): Promise<TaskSigner> {
  const { session, holder, service } = await getVtaSession(vtaDid, restBaseUrl);
  // Fetched by id rather than found in a listing, which would miss an entry
  // past the first page.
  const { entry } = await vaultGet(session, { holder, service, id: entryId });
  if (!entry.principalDid) {
    throw new Error(`vault entry ${entryId} names no persona DID`);
  }
  const did = entry.principalDid;
  // Through `signAsEntry`, so a persona's approve-response is signed at 0.4 on
  // the person's user verification (VTI-KEY-089, item 7a); anything else at
  // 0.2 as `vaultTaskSigner` would.
  return {
    did,
    sign: async (envelope) => {
      const signed = await signAsEntry(vtaDid, restBaseUrl, entryId, envelope as unknown as Record<string, unknown>);
      const proof = (signed as { proof?: unknown }).proof;
      if (!proof) {
        throw new Error(`vault/sign-trust-task: the VTA returned an envelope with no proof for ${did}`);
      }
      // In place, as `vaultTaskSigner` does: the channel sends the envelope it
      // already holds.
      (envelope as { proof?: unknown }).proof = proof;
    },
  };
}

async function doDidcommLogin(
  req: OffscreenDidcommLoginRequest,
): Promise<RuntimeLoginResponse> {
  // A per-site persona signs in over REST, never here: the RP acts on a
  // DIDComm or TSP document only when its signer is its sender, and the
  // persona's keys stay at the agent. Refused before anything is resolved or
  // signed, rather than at the channel's own check.
  const refusal = didcommLoginRefusal(req.entryId);
  if (refusal) return { ok: false, error: refusal };

  // Same IndexedDB-backed holder the popup/background use (shared extension
  // origin), so the DID is identical to the `login()` path.
  const sw = createStopwatch();
  const { identity, signing } = await loadHolder(req.vtaDid);
  sw.mark("load holder");

  // A session to the **RP's control DID**, not to a VTA. `buildVtaSession`
  // resolves whatever services the peer publishes and orders them
  // TSP > DIDComm > REST — nothing in it is VTA-specific but the name, so a
  // relying party gets the same chain every VTA operation has had since #79.
  //
  // The mediator the caller supplied still seeds the DIDComm channel: an RP
  // reached through a mediator has that in its document, and a page that names
  // one is answering for a peer whose document may not.
  const advertised = await resolveVtaServices(req.params.controlDid).catch(
    () => ({}) as VtaServices,
  );
  const services: VtaServices = {
    ...advertised,
    ...(advertised.didcomm || !req.params.mediatorDid
      ? {}
      : { didcomm: { mediatorDid: req.params.mediatorDid } }),
  };
  sw.mark("resolve rp services");

  const { session } = await buildVtaSession(
    req.params.controlDid,
    { holder: identity, signing },
    (mediatorDid) => getWarmSession(mediatorDid, req.vtaDid),
    { services },
  );
  sw.mark("rp session");

  const service = await resolveKeyAgreement(req.params.controlDid);

  // `auth/challenge` then `auth/authenticate`, as Trust Tasks. The RP
  // establishes the caller from the proof on the document, so this is the same
  // rule on every transport — where the bespoke DIDComm login it replaces
  // authenticated on the authcrypt sender and never read the challenge at all.
  //
  // Needs an RP that dispatches the auth family (affinidi-webvh-service #171).
  const rpSession = await loginViaTrustTask({
    sender: session,
    holder: identity,
    service,
    ...(req.params.scope ? { scope: req.params.scope } : {}),
  });
  sw.mark("authenticate (trust-task)");
  // The page-level result keeps the shape it has always had.
  return { ok: true, result: didcommLoginResult(rpSession, signing.did, sw.marks) };
}

/**
 * Obtain the fresh approval a `release: stepUp` disclosure needs.
 *
 * The same enforced order as `doApproveSessionStepUp`: **verify, then show, then sign.**
 * Everything the human reads is taken from *inside* the agent's signature, per
 * the spec's "consumers MUST verify the proof BEFORE surfacing the reason" —
 * and here the reason is the list of facts about to leave, so the rule matters
 * more rather than less.
 *
 * `verifyDisclosureStepUp` adds the check the generic verifier cannot make: the
 * `previewId` inside the signature must equal the one the refusal named. The
 * refusal's copy is unsigned, so approving against it would mean the holder
 * read a prompt describing one disclosure and authorised whichever the
 * signature meant.
 *
 * A refused request returns before the prompt, so the holder is never shown a
 * claim list this wallet could not verify. A declined prompt sends nothing and
 * the agent's challenge lapses on its TTL.
 */
async function doDisclosureStepUp(
  req: OffscreenDisclosureStepUpRequest,
): Promise<{ ok: true } | { ok: false; error: string }> {
  const verified = await verifyDisclosureStepUp(
    { kind: "stepUpRequired", ...req.refusal },
    { enrolledExecutorDids: await enrolledExecutorDids(req.vtaDid) },
  );
  if (!verified.ok) return { ok: false, error: `step-up request refused: ${verified.reason}` };

  const ask: RuntimeDisclosureStepUpConsentRequest = {
    type: RUNTIME_DISCLOSURE_STEP_UP_CONSENT,
    origin: req.origin,
    agentDid: verified.issuer,
    claimTypes: [...verified.context.claimTypes],
    ...(verified.context.verifierDid !== undefined
      ? { verifierDid: verified.context.verifierDid }
      : {}),
    ...(verified.context.purpose !== undefined ? { purpose: verified.context.purpose } : {}),
  };
  const decision = (await chrome.runtime.sendMessage(ask)) as
    | RuntimeDisclosureStepUpConsentResponse
    | undefined;
  // Anything but an explicit true — a vanished background, a malformed reply —
  // is a denial. A prompt the holder never saw must not become an approval.
  if (decision?.approved !== true) return { ok: false, error: "user declined the step-up approval" };

  // An ordinary Trust Task: the channel signs it as the holder, for the
  // purpose its type decides — `assertionMethod` for 0.7, `authentication`
  // for 0.8 — which IS the gate the approve-response requires, so the payload
  // carries no proof of its own. The version is the one the agent's
  // `expects` asked for, decided in `verifyDisclosureStepUp` before the
  // prompt (0.7 when the refusal named none).
  await doRequestTask({
    target: OFFSCREEN_TARGET,
    type: OFFSCREEN_REQUEST_TASK,
    vtaDid: req.vtaDid,
    ...(req.restBaseUrl !== undefined ? { restBaseUrl: req.restBaseUrl } : {}),
    origin: req.origin,
    params: {
      type: verified.responseType,
      payload: disclosureApprovalPayload(verified.request, true) as unknown as Record<
        string,
        unknown
      >,
    },
  } as OffscreenRequestTaskRequest);
  return { ok: true };
}

async function doApproveSessionStepUp(
  req: OffscreenApproveSessionStepUpRequest,
): Promise<RuntimeApproveSessionStepUpResponse> {
  // Same IndexedDB-backed holder the popup/background use, so the DID is
  // identical to the base-login path being elevated.
  const sw = createStopwatch();
  const { signing: holderSigning } = await loadHolder(req.vtaDid);
  sw.mark("load holder");
  // Answer as the identity that signed in: a persona signs through the VTA,
  // the only place its key exists; otherwise the wallet's own key.
  const signing = req.entryId
    ? await personaTaskSigner(req.vtaDid, req.restBaseUrl, req.entryId)
    : holderSigning;

  // The flow itself — verify → consent → sign, in that enforced order — lives
  // in core (`performRpStepUp`), where it is unit tested. This function
  // contributes only what core cannot know: the holder identity, the
  // enrolled-executor set, and how to reach a human. The consent prompt fires
  // HERE, mid-flow, via the background (only it can open windows): after
  // `verifyStepUpApproveRequest` has passed on the approve-request the page
  // handed in — so the `reason` the human reads comes from inside the verified
  // signature, per the spec's "consumers MUST verify the proof BEFORE
  // surfacing the reason" — and before anything is signed. A refused
  // approve-request (bad proof, non-enrolled signer, issuer ≠ rpDid, another
  // holder) returns before the consent callback runs, so no prompt is ever
  // raised for it; a declined prompt signs nothing, and the RP's challenge
  // lapses on its TTL. The page sends the signed approve-response itself.
  const outcome = await performRpStepUp({
    approveRequest: req.params.approveRequest,
    // Which version answers it — the RP's own list, read in core; absent
    // means 0.7.
    ...(req.params.expects !== undefined ? { expects: req.params.expects } : {}),
    signing,
    rpDid: req.params.rpDid,
    // The enrolled set plus the RP this origin signed in to: signing in is
    // what enrolls an RP for its own step-ups (`rpStepUpExecutorDids`).
    enrolledExecutorDids: rpStepUpExecutorDids(
      await enrolledExecutorDids(req.vtaDid),
      req.signedInRpDid,
      req.params.rpDid,
    ),
    onMark: (label) => sw.mark(label),
    requestConsent: async (ctx) => {
      const ask: RuntimeStepUpConsentRequest = {
        type: RUNTIME_STEP_UP_CONSENT,
        origin: req.origin,
        rpDid: req.params.rpDid,
        holderDid: signing.did,
        ...(ctx.reason !== undefined ? { reason: ctx.reason } : {}),
      };
      const result = (await chrome.runtime.sendMessage(ask)) as
        | RuntimeStepUpConsentResponse
        | undefined;
      // Anything but an explicit true — including a vanished background or a
      // malformed reply — is a denial.
      return result?.approved === true;
    },
  });
  if (!outcome.ok) {
    console.warn("[pnm step-up]", outcome.error);
    return { ok: false, error: outcome.error };
  }
  return {
    ok: true,
    result: {
      approveResponse: outcome.approveResponse as unknown as Record<string, unknown>,
      holderDid: signing.did,
    },
  };
}
