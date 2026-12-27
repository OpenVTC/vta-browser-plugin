/// <reference types="chrome" />

// Service worker. Owns the wallet's holder identity and gates every login
// behind a user-consent prompt. Both logins run in an offscreen document (see
// `offscreen.ts`), because signing needs the unwrapped holder key and the
// transports need dynamic `import()` + a DOM, which a service worker lacks.
//
// Login: content → RUNTIME_LOGIN → consent → offscreen Trust Task login (HTTPS) → tokens.
// DIDComm flow: content → RUNTIME_LOGIN_DIDCOMM → consent → offscreen doc.

import { senderRefusal } from "./sender-gating.js";
import {
  pageSignBindingRefusal,
  pageSignRefusal,
  pageStepUpBindingRefusal,
  pageTaskRefusal,
} from "./page-task-policy.js";
import {
  ISSUED_STATEMENT_TTL_MS,
  approverResponseRefusal,
  approverResponseStatementId,
  attestApproverPurposeRefusal,
  decisionResponseRefusal,
  decisionStatementId,
  decisionSummaryText,
  isApproverSignedDecision,
  isApproverSignedResponse,
  pageApproverAudienceRefusal,
  approverConsentRecord,
  renderSignDocument,
  SIGN_DOCUMENT_PREFIX,
  type ApproverConsentRequest,
  type IssuedApproverStatement,
  APPROVER_CONSENT_PREFIX,
} from "./approver-policy.js";
import {
  disclosureStepUpFrom,
  type DisclosureStepUpRequired,
} from "@openvtc/pnm-core/persona";
import {
  IndexedDBKVStore,
  isDidKey,
  isKeyAuthorizationType,
  listPendingInbound,
  STEP_UP_APPROVER_SETUP_REQUIRED,
} from "@openvtc/pnm-core";
import {
  parseActiveVtaDid,
  parseAllVtaDids,
  readActiveHolderDid,
  readActiveVtaDid,
  readAgentMediatorDids,
  readAllVtaDids,
} from "./active-vta.js";
import { checkOriginPin, pinOrigin, readOriginPin, type OriginPinStatus } from "./origin-pin.js";
import { RoomPageGates, type PortLike } from "./room-page-background.js";
import type { PageSession } from "./room-session-grant.js";
import {
  DIRECTORY_CONSENT_PREFIX,
  DirectoryPageGates,
  marksGrantKey,
  type DirectoryConsentView,
  type MarksGrant,
} from "./directory-page.js";
import { GIT_CONSENT_PREFIX, GitPageGates, type GitConsentView } from "./git-page.js";
import { PaymentsPageGates, type HeldEnrolment } from "./payments-page.js";
import {
  NOTIFICATION_CONSENT_PREFIX,
  NotificationsPageGates,
  type NotificationAnswerConsentView,
} from "./notifications-page.js";
import {
  ELECTION_CONSENT_PREFIX,
  ELECTION_PROGRESS_PREFIX,
  ElectionsPageGates,
  type ElectionConsentView,
  type RememberedVote,
} from "./elections-page.js";
import { RoomOffers, RoomOffersRefusal } from "./room-offers-background.js";
import type { RoomOfferConsentView } from "./room-offers-policy.js";
import {
  grantsKey,
  mergeRoomNames,
  roomNamesKey,
  ROOM_CONSENT_PREFIX,
  ROOM_GRANTS_PREFIX,
  type RoomGrant,
  type RoomShareConsentView,
  type RoomWriteConsentView,
} from "./room-page-policy.js";
import { isOriginTrusted, trustOrigin } from "./trusted-sites.js";
import { promptMayRemember, trustMaySkipPrompt } from "./login-consent.js";
import {
  forgetSiteIdentity,
  HOLDER_IDENTITY,
  prefersHolderIdentity,
  rememberHolderIdentity,
} from "./site-identity.js";
import {
  bindProfile,
  decideSiteIdentity,
  matchProfileEntry,
  PROFILE_SECRET_KIND,
} from "./first-use-profile.js";
import {
  attestedOrigin,
  registerPushChannel,
  type TaskConsentRequestPayload,
} from "@openvtc/pnm-core";
import { subscribeToPush } from "./push.js";
import { WebAuthnPrfSecretWrap } from "./webauthn-prf-wrap.js";
import {
  OFFSCREEN_DIDCOMM_LOGIN,
  OFFSCREEN_GET_STATUS,
  OFFSCREEN_TRANSPORT_HEALTH,
  OFFSCREEN_RUN_DIAGNOSTICS,
  OFFSCREEN_CREATE_CONTEXT,
  OFFSCREEN_DERIVE_SIGNING_KEY_ID,
  OFFSCREEN_HOLDER_STATE,
  OFFSCREEN_LIST_CONTEXTS,
  OFFSCREEN_LIST_DIDS,
  OFFSCREEN_UNLOCK_PRF,
  OFFSCREEN_UNLOCK_APPROVER,
  OFFSCREEN_FORGET_HOLDER_RECORD,
  OFFSCREEN_REFRESH_VTA_TRANSPORTS,
  OFFSCREEN_REST_LOGIN,
  OFFSCREEN_SET_WAKE,
  OFFSCREEN_WALLET_LOCK_STATE,
  OFFSCREEN_APPROVER_STATE,
  OFFSCREEN_ONBOARD_CONNECT,
  OFFSCREEN_ONBOARD_CONTEXTS,
  OFFSCREEN_ONBOARD_PREPARE,
  OFFSCREEN_SIGN_TRUST_TASK,
  OFFSCREEN_START_INBOUND,
  OFFSCREEN_SET_DID_RESOLVER,
  type DidResolverVta,
  OFFSCREEN_APPROVE_SESSION_STEP_UP,
  OFFSCREEN_TARGET,
  OFFSCREEN_VAULT_DELETE,
  OFFSCREEN_VAULT_LIST,
  OFFSCREEN_VAULT_PROXY_LOGIN,
  OFFSCREEN_VAULT_RELEASE,
  OFFSCREEN_VAULT_UPSERT,
  OFFSCREEN_VERIFY_DID,
  RUNTIME_API_GET,
  RUNTIME_API_POST,
  RUNTIME_VAULT_DELETE,
  RUNTIME_VAULT_LIST,
  RUNTIME_VAULT_LIST_PAGE,
  RUNTIME_VAULT_PROXY_LOGIN,
  RUNTIME_VAULT_PROXY_LOGIN_PAGE,
  RUNTIME_WALLET_PROFILE,
  RUNTIME_VAULT_RELEASE,
  RUNTIME_VAULT_UPSERT,
  OFFSCREEN_LOCK_WALLET,
  RUNTIME_CONSENT_RESULT,
  RUNTIME_BROADCAST_EVENT,
  RUNTIME_LOCK_WALLET,
  RUNTIME_LOGIN,
  RUNTIME_LOGIN_DIDCOMM,
  RUNTIME_MEDIATOR_STATUS,
  RUNTIME_TRANSPORT_HEALTH,
  RUNTIME_RUN_DIAGNOSTICS,
  RUNTIME_EMIT_WALLET_EVENT,
  RUNTIME_NOTIFY,
  type RuntimeNotifyRequest,
  type WalletEventKind,
  RUNTIME_CREATE_CONTEXT,
  RUNTIME_DERIVE_SIGNING_KEY_ID,
  RUNTIME_HOLDER_STATE,
  RUNTIME_LIST_CONTEXTS,
  RUNTIME_LIST_DIDS,
  RUNTIME_FORGET_HOLDER_RECORD,
  RUNTIME_RESTART_INBOX,
  RUNTIME_REFRESH_VTA_TRANSPORTS,
  RUNTIME_UNLOCK_PRF,
  RUNTIME_UNLOCK_APPROVER,
  type RuntimeUnlockApproverRequest,
  type RuntimeUnlockApproverResponse,
  RUNTIME_WALLET_LOCK_STATE,
  RUNTIME_ONBOARD_CONNECT,
  RUNTIME_ONBOARD_CONTEXTS,
  RUNTIME_ONBOARD_PREPARE,
  PAGE_FACING_RUNTIME_TYPES,
  RUNTIME_REQUEST_TASK,
  RUNTIME_DISCLOSE,
  type RuntimeDiscloseRequest,
  type RuntimeDiscloseResponse,
  RUNTIME_MANAGER_TASK,
  RUNTIME_ROOM_FILES_PREPARE,
  RUNTIME_ROOMS_PAGE,
  RUNTIME_ROOM_OFFERS,
  RUNTIME_ROOM_SESSION_GRANTS,
  type RuntimeRoomSessionGrantsRequest,
  type RuntimeRoomSessionGrantsResponse,
  RUNTIME_NOTIFIED_ELECTION,
  type RuntimeNotifiedElectionRequest,
  type RuntimeNotifiedElectionResponse,
  OFFSCREEN_ROOM_OFFERS,
  type OffscreenRoomOffersResponse,
  type RuntimeRoomOffersRequest,
  type RuntimeRoomOffersResponse,
  ROOM_FILES_PAGE_PORT,
  ROOM_WATCH_PAGE_PORT,
  RUNTIME_ROOMS_KEYS_CHANGED,
  type RuntimeRoomsKeysChanged,
  OFFSCREEN_ROOMS_PAGE,
  type OffscreenRoomsPageResponse,
  type RuntimeRoomsPageRequest,
  RUNTIME_DIRECTORY_PAGE,
  OFFSCREEN_DIRECTORY_PAGE,
  type OffscreenDirectoryPageResponse,
  type RuntimeDirectoryPageRequest,
  RUNTIME_NOTIFICATIONS_PAGE,
  OFFSCREEN_NOTIFICATIONS_PAGE,
  type OffscreenNotificationsPageResponse,
  type RuntimeNotificationsPageRequest,
  RUNTIME_GIT_PAGE,
  OFFSCREEN_GIT_PAGE,
  type OffscreenGitPageResponse,
  type RuntimeGitPageRequest,
  RUNTIME_PAYMENTS_PAGE,
  OFFSCREEN_PAYMENTS_PAGE,
  type OffscreenPaymentsPageResponse,
  type RuntimePaymentsPageRequest,
  RUNTIME_ELECTIONS_PAGE,
  OFFSCREEN_ELECTIONS_PAGE,
  type OffscreenElectionsPageResponse,
  type RuntimeElectionsPageRequest,
  OFFSCREEN_ROOM_HOST_ENDPOINT,
  ROOM_FILES_PORT,
  type RuntimeRoomFilesPrepareRequest,
  type RuntimeRoomFilesPrepareResponse,
  type OffscreenRoomHostEndpointResponse,
  RUNTIME_MEDIATOR,
  OFFSCREEN_MEDIATOR,
  type RuntimeMediatorRequest,
  type RuntimeMediatorResponse,
  RUNTIME_SIGN_TRUST_TASK,
  RUNTIME_APPROVER_IDENTITY,
  RUNTIME_APPROVE_STEP_UP,
  RUNTIME_ATTEST_APPROVER,
  RUNTIME_APPROVE_DECISION,
  OFFSCREEN_STEP_UP_APPROVER,
  type StepUpApproverOp,
  type OffscreenStepUpApproverResponse,
  type RuntimeApproverIdentityRequest,
  type RuntimeApproverIdentityResponse,
  type RuntimeApproveStepUpRequest,
  type RuntimeAttestApproverRequest,
  type RuntimeApproveDecisionRequest,
  type RuntimeApproverStatementResponse,
  RUNTIME_TASK_CONSENT,
  CONSENT_KEEPALIVE_PORT,
  RUNTIME_STEP_UP_CONSENT,
  OFFSCREEN_DISCLOSURE_STEP_UP,
  RUNTIME_DISCLOSURE_STEP_UP_CONSENT,
  type OffscreenDisclosureStepUpRequest,
  type OffscreenDisclosureStepUpResponse,
  type RuntimeDisclosureStepUpConsentRequest,
  type RuntimeDisclosureStepUpConsentResponse,
  type RelayTaskFailure,
  type DiscloseResult,
  RUNTIME_APPROVE_SESSION_STEP_UP,
  RUNTIME_APPROVER_STATE,
  RUNTIME_RESOLVE_AGENT_NAME,
  RUNTIME_VERIFY_RP_DID,
  type MediatorConnectionState,
  type MediatorStatusResult,
  type RuntimeTransportHealthResponse,
  type RuntimeRunDiagnosticsRequest,
  type RuntimeRunDiagnosticsResponse,
  type OffscreenDidcommLoginRequest,
  type OffscreenSetWakeResponse,
  type OffscreenApproveSessionStepUpRequest,
  type RuntimeApiGetRequest,
  type RuntimeApiGetResponse,
  type RuntimeApiPostRequest,
  type RuntimeConsentResult,
  type RuntimeLoginDidcommRequest,
  type RuntimeLoginRequest,
  type RuntimeLoginResponse,
  type RuntimeMediatorStatusResponse,
  type RuntimeCreateContextRequest,
  type RuntimeCreateContextResponse,
  type RuntimeDeriveSigningKeyIdRequest,
  type RuntimeDeriveSigningKeyIdResponse,
  type RuntimeHolderStateResponse,
  type RuntimeListContextsResponse,
  type RuntimeListDidsRequest,
  type RuntimeListDidsResponse,
  type RuntimeForgetHolderRecordRequest,
  type RuntimeForgetHolderRecordResponse,
  type RuntimeRefreshVtaTransportsRequest,
  type RuntimeRefreshVtaTransportsResponse,
  type RuntimeUnlockPrfRequest,
  type RuntimeUnlockPrfResponse,
  type RuntimeWalletLockStateRequest,
  type RuntimeWalletLockStateResponse,
  type RuntimeOnboardConnectResponse,
  type RuntimeOnboardConnectRequest,
  type RuntimeOnboardPrepareRequest,
  type RuntimeOnboardContextsResponse,
  type RuntimeOnboardPrepareResponse,
  OFFSCREEN_REQUEST_TASK,
  type OffscreenRequestTaskResponse,
  type RuntimeRequestTaskRequest,
  type RuntimeRequestTaskResponse,
  type RuntimeManagerTaskRequest,
  type RuntimeManagerTaskResponse,
  type RuntimeSignTrustTaskRequest,
  type RuntimeSignTrustTaskResponse,
  type RuntimeStepUpConsentRequest,
  type RuntimeStepUpConsentResponse,
  type RuntimeApproveSessionStepUpRequest,
  type RuntimeApproveSessionStepUpResponse,
  type RuntimeVaultDeleteRequest,
  type RuntimeVaultDeleteResponse,
  type RuntimeVaultListRequest,
  type RuntimeVaultListResponse,
  type RuntimeVaultListPageRequest,
  type RuntimeVaultProxyLoginPageRequest,
  type RuntimeVaultProxyLoginRequest,
  type RuntimeVaultProxyLoginResponse,
  type RuntimeVaultReleaseRequest,
  type RuntimeVaultReleaseResponse,
  type ProxyLoginParams,
  type RuntimeWalletProfileRequest,
  type RuntimeWalletProfileResponse,
  type RuntimeVaultUpsertRequest,
  type RuntimeVaultUpsertResponse,
  type RuntimeApproverStateResponse,
  type RuntimeResolveAgentNameRequest,
  type RuntimeResolveAgentNameResponse,
  type RuntimeVerifyRpDidRequest,
  type RuntimeVerifyRpDidResponse,
  type VerifyRpDidResult,
} from "./bridge-protocol.js";
import { relayFailure } from "./relay-failure.js";
import { clearLegacyInbox, getSettings, inboxFor, inboxToAdopt, setInbox, setSettings } from "./config.js";
import { providerMatches, syncProviderRegistration } from "./content-registration.js";
import {
  AGENT_NAME_UNREADABLE,
  AgentNameError,
  resolveAgentName,
} from "./agent-name.js";
import {
  HOST_PERMISSION_REQUIRED,
  displayHostFor,
  hasOriginPermission,
} from "./host-permissions.js";
import { proxyTargetRefusal, vetEgressUrl } from "./proxy-url.js";
import { displayText } from "./prompt-text.js";
import { ConsentReplayLedger, replayKey } from "./consent-replay.js";
import { deliverConsentResult, openConsentWindow, type ConsentDecision } from "./consent-window.js";
import { parseTriggerLink, outcomeOf, triggerLinkMessage } from "@openvtc/pnm-core/links";
import { isTriggerLinkShaped } from "./trigger-link-click.js";
import type { StepUpReadResult, StepUpAnswerResult } from "./step-up-flows.js";
import {
  RUNTIME_PASTED_LINK,
  OFFSCREEN_STEP_UP_FLOW,
  STEP_UP_IDENTITY_CHOICE_PREFIX,
  type StepUpIdentityChoiceView,
  type RuntimePastedLinkRequest,
  type RuntimeStepUpLinkResponse,
  type OffscreenStepUpFlowOp,
  type OffscreenStepUpFlowResponse,
  RUNTIME_TRIGGER_LINK,
  RUNTIME_TRIGGER_LINK_NUMBER,
  RUNTIME_WALLET_READY,
  RUNTIME_SIGN_IN_STEP,
  OFFSCREEN_SIGN_IN_STEP,
  OFFSCREEN_KEY_AUTHORIZATION_STEP,
  type OffscreenKeyAuthorizationStepRequest,
  type OffscreenKeyAuthorizationStepResponse,
  RUNTIME_APPROVAL_UV_OPEN,
  OFFSCREEN_APPROVAL_UV_STEP,
  type RuntimeApprovalUvOpenRequest,
  type RuntimeApprovalUvOpenResponse,
  type OffscreenApprovalUvStepRequest,
  type OffscreenApprovalUvStepResponse,
  RUNTIME_UV_SETTINGS,
  OFFSCREEN_UV_SETTINGS,
  type RuntimeUvSettingsRequest,
  type RuntimeUvSettingsResponse,
  type OffscreenUvSettingsRequest,
  OFFSCREEN_SIGN_IN_PAGE_NUMBER,
  type OffscreenSignInPageNumberRequest,
  type RuntimeTriggerLinkNumberRequest,
  type RuntimeTriggerLinkRequest,
  type RuntimeSignInStepRequest,
  type RuntimeSignInStepResponse,
  type OffscreenSignInStepRequest,
} from "./bridge-protocol.js";
import { PageRefusal, pageFailure } from "./page-error.js";
import { failureLogFields } from "./sign-in-failure.js";

/** Consent-gated requests awaiting their one exempt replay. In-memory by
 *  design: a service-worker restart loses it, and losing it costs one extra
 *  confirm rather than admitting anything. */
const consentReplays = new ConsentReplayLedger();

// Keep the provider registration in step with the grants.
//
// Three triggers, and all three are needed. `onStartup` covers a browser
// restart where the persisted registration and the grants may disagree. The
// permission events cover the live case — granting an origin in the popup has
// to start the provider there without a restart, and revoking has to stop it.
// The service worker also runs this on every cold start, because MV3 evicts
// it constantly and a missed event would otherwise persist until the next one.
chrome.permissions.onAdded.addListener(() => void syncProviderRegistration());
chrome.permissions.onRemoved.addListener(() => void syncProviderRegistration());
chrome.runtime.onStartup.addListener(() => {
  void syncProviderRegistration();
  void followAgentInbox();
});
void syncProviderRegistration().then((matches) => {
  console.info(
    matches.length > 0
      ? `[pnm] page provider registered for: ${matches.join(", ")}`
      : "[pnm] page provider registered for no sites — grant one to enable sign-in",
  );
});

chrome.runtime.onInstalled.addListener((details) => {
  console.info("[pnm] extension installed:", details.reason);
  void ensurePushWake();
  // An update is the other moment worth one DID-document read: it is when a
  // deployment's pieces tend to move together.
  void followAgentInbox();

  // Fresh install: open setup in a tab rather than leaving the user to find
  // it. The order of the steps there is load-bearing — the agent's address
  // comes first because its mediator is resolved from it — and a user who
  // starts from the toolbar popup instead has no way to know that. This is
  // also the only container the flow's native dialogs survive (crbug
  // 40721470). Install only: doing it on every update would hijack a tab
  // during the dev edit-reload loop.
  if (details.reason === "install") {
    void chrome.tabs.create({ url: chrome.runtime.getURL("options.html#setup") });
  }

  // Re-register the provider for whatever is granted. An update replaces the
  // extension's registrations, so without this the provider quietly stops
  // running everywhere until the next permission change.
  void syncProviderRegistration();
  // On update (the dev-iteration case the operator hits constantly:
  // edit the plugin → "Reload" in chrome://extensions), reload every
  // tab that the content script matches. Without this, the OLD content
  // script in those tabs is orphaned — its chrome.runtime.* calls all
  // fail with "Extension context invalidated" — and the operator has
  // to manually refresh each RP page. The reload re-injects a fresh
  // content script that's wired to the new background.
  //
  // Gated on `reason === "update"` (a `Reload` from chrome://extensions
  // surfaces as that). Fresh installs have no relevant tabs open. The
  // browser-startup case (`reason === "chrome_update"` or absent
  // onInstalled fire) leaves tabs alone.
  if (details.reason === "update") {
    void reloadContentScriptTabs();
  }
});

/** Origins the provider currently runs on.
 *
 *  Was read from `manifest.content_scripts`. That list no longer exists — the
 *  provider is registered dynamically for granted origins only
 *  (content-registration.ts) — and leaving the manifest lookup in place would
 *  have made both callers silently no-op: no tab reloads after an update, and
 *  no wallet events reaching any page. */
async function providerMatchPatterns(): Promise<string[]> {
  const all = await chrome.permissions.getAll();
  return providerMatches(all.origins ?? []);
}

/** Reload every tab the provider runs on. Called from `onInstalled` after an
 *  extension update so open RP pages pick up a fresh content script wired to
 *  the new background SW. */
async function reloadContentScriptTabs(): Promise<void> {
  const matches = await providerMatchPatterns();
  if (matches.length === 0) return;
  const tabs = await chrome.tabs.query({ url: matches });
  for (const tab of tabs) {
    if (tab.id === undefined) continue;
    try {
      await chrome.tabs.reload(tab.id);
    } catch (e) {
      console.warn("[pnm] tab reload failed:", tab.id, e);
    }
  }
}

/** Broadcast a wallet-lifecycle event to every tab whose URL matches
 *  the content-script pattern. The content scripts forward to their
 *  page-world provider, which dispatches as a `vtawallet:<kind>`
 *  window event. Best-effort — `chrome.tabs.sendMessage` to a tab
 *  with no content-script listener throws and is swallowed. */
// ── chrome.storage.local is the extension's, not the pages' ──────────────────
//
// By default `local` is readable and writable from content scripts, and it
// holds security decisions: remembered sites (`trusted-site:`), origin → RP pins
// (`origin-pin:`), room shares and their reaction grants (`room-grants:`), the
// active connection with its endpoints and inbox map, and which elections the
// member voted in (`election-vote:`). Code in a compromised renderer could
// remember itself, pin itself to any RP, share itself rooms, or move the
// wallet's inbox. Close it to trusted contexts (extension pages and the worker)
// every time the worker starts — the call is idempotent and cheap.
void chrome.storage.local
  .setAccessLevel({ accessLevel: "TRUSTED_CONTEXTS" })
  .catch((e: unknown) => {
    // eslint-disable-next-line no-console
    console.error("[background] could not close chrome.storage.local to content scripts", e);
  });

async function broadcastWalletEvent(
  event: WalletEventKind,
  detail?: Record<string, unknown>,
  /** When set, only tabs on these origins. */
  onlyOrigins?: readonly string[],
): Promise<void> {
  const matches = await providerMatchPatterns();
  if (matches.length === 0) return;
  const all = await chrome.tabs.query({ url: matches });
  const tabs = onlyOrigins
    ? all.filter((t) => {
        try {
          return t.url !== undefined && onlyOrigins.includes(new URL(t.url).origin);
        } catch {
          return false;
        }
      })
    : all;
  const msg = {
    type: RUNTIME_BROADCAST_EVENT,
    event,
    ...(detail ? { detail } : {}),
  };
  for (const tab of tabs) {
    if (tab.id === undefined) continue;
    try {
      await chrome.tabs.sendMessage(tab.id, msg);
    } catch {
      // No content-script receiver in this tab — fine. Either the URL
      // matched but the script hasn't loaded yet, or it was a non-page
      // tab. Don't log; this is the common case.
    }
  }
}

// Web Push wake-up (binding https://trusttasks.org/binding/push/0.1).
// Registered at top level so it's active when an inbound push wakes the worker.
// A contentless wake is a doorbell: its job is to spin the offscreen doc back up
// and drain the mediator, not to carry content (see `handlePushWake`).
self.addEventListener("push", (event) => {
  const pushEvent = event as PushEvent;
  let body = "";
  try {
    body = pushEvent.data ? pushEvent.data.text() : "";
  } catch {
    body = "(unreadable payload)";
  }
  console.info("[pnm push] push received:", body);
  pushEvent.waitUntil(handlePushWake(body));
});

/** Handle a contentless wake (binding §2). The push payload is an *untrusted
 *  hint* — the authoritative messages come only from authenticated mediator
 *  pickup — so we don't act on `body`; we just use the wake to re-establish the
 *  inbound mediator sessions for every onboarded VTA. On (re)connect those
 *  sessions drain queued DIDComm Trust Tasks (e.g. an RP confirm-request) and
 *  the existing inbound handler runs the consent → signed-response flow.
 *
 *  This runs inside the push event's `waitUntil` so the service worker stays
 *  alive until the drain is kicked — unlike the fire-and-forget
 *  `startInboundListener()` on plain spin-up, which the browser may terminate
 *  before it completes. `userVisibleOnly: true` requires we show a notification
 *  per push; the wording is generic (no task content from the push). */
async function handlePushWake(body: string): Promise<void> {
  const reg = (self as unknown as { registration: ServiceWorkerRegistration }).registration;
  const notify = reg.showNotification("VTA Wallet", {
    body: body || "Checking for pending requests…",
  });
  try {
    await startInboundListener();
  } catch (e) {
    console.warn("[pnm push] wake-drain failed:", e);
  }
  await notify;
}

// Subscribe once the worker is *active*. On a cold start (install/update) the
// top-level call below runs before activation, when `pushManager.subscribe`
// throws "no active Service Worker"; the `activate` event is the first point the
// worker is active, so re-run there. (`clients.claim()` lets this worker control
// already-open pages immediately, so a freshly-installed SW doesn't sit idle.)
self.addEventListener("activate", (event) => {
  const e = event as ExtendableEvent;
  e.waitUntil(
    (async () => {
      try {
        await (self as unknown as { clients: Clients }).clients.claim();
      } catch {
        // best-effort
      }
      await ensurePushWake();
    })(),
  );
});

// Also attempt on every warm spin-up (MV3 workers are ephemeral; a wake/event
// re-evaluates this script with the worker already active, so no `activate`
// fires). `subscribeToPush` no-ops when the worker isn't active yet.
void ensurePushWake();

/**
 * Web Push wake-up wiring (binding https://trusttasks.org/binding/push/0.1).
 *
 *   1. Subscribe to Web Push (gateway VAPID key when configured).
 *   2. `push/register` the subscription with the gateway → opaque WakeHandle
 *      (plain unauthenticated fetch — `register` is open; the handle is useless
 *      until provisioned). Runs SW-side: no DIDComm needed.
 *   3. `device/set-wake` conveys the handle to the active VTA, relayed to the
 *      offscreen doc (set-wake authcrypts to the VTA; the holder identity only
 *      unwraps there).
 *
 * Best-effort and idempotent: no gateway configured → just subscribe; no active
 * VTA → register is skipped (logged). The contentless wake then lands in the
 * `push` handler above.
 */
async function ensurePushWake(): Promise<void> {
  const sub = await subscribeToPush();
  if (!sub) return;

  const { pushGatewayUrl } = await getSettings();
  if (!pushGatewayUrl) return; // push is opt-in until a gateway is configured

  const active = await readActiveConnection();
  if (!active.ok) {
    console.info(`[pnm push] subscribed; skipping gateway register — ${active.error}`);
    return;
  }

  const json = sub.toJSON();
  const p256dh = json.keys?.p256dh;
  const auth = json.keys?.auth;
  if (!json.endpoint || !p256dh || !auth) {
    console.warn("[pnm push] subscription is missing Web Push keys; cannot register");
    return;
  }

  try {
    const handle = await registerPushChannel({
      gatewayUrl: pushGatewayUrl,
      registration: {
        platform: "webpush",
        endpoint: json.endpoint,
        keys: { p256dh, auth },
      },
      controllerVtaDid: active.conn.vtaDid,
    });
    console.info("[pnm push] registered with gateway; handle:", JSON.stringify(handle));

    // Convey the handle to the VTA. Relayed to offscreen — set-wake authcrypts
    // to the VTA and the holder identity only unwraps there. Suggest the
    // device's mediator as a trigger (the VTA owns the final allowlist).
    const raw = await readActiveConnectionRaw();
    await ensureOffscreenDocument();
    const resp = (await chrome.runtime.sendMessage({
      target: OFFSCREEN_TARGET,
      type: OFFSCREEN_SET_WAKE,
      vtaDid: active.conn.vtaDid,
      restBaseUrl: active.conn.restBaseUrl,
      wakeHandle: handle,
      pushPlatform: "webpush",
      // The agent's relay: DIDComm's, else TSP's (`agentRelayMediator`'s rule).
      ...((raw?.mediatorDid ?? raw?.tspMediatorDid)
        ? { suggestedTriggers: [(raw?.mediatorDid ?? raw?.tspMediatorDid) as string] }
        : {}),
    })) as OffscreenSetWakeResponse;

    if (resp?.ok) {
      console.info(
        "[pnm push] device/set-wake ok — pushCapable:",
        resp.result?.pushCapable,
        "triggers:",
        resp.result?.triggerPolicy?.allowedTriggers ?? [],
      );
    } else {
      console.warn("[pnm push] device/set-wake failed:", resp?.error);
    }
  } catch (e) {
    console.warn("[pnm push] gateway register / set-wake failed:", e);
  }
}

// Bring up the offscreen doc + its persistent inbound mediator session so the
// wallet can receive RP-initiated confirm requests. Idempotent (both
// ensureOffscreenDocument and the offscreen's startInbound no-op if already
// running), so it's safe to call on every worker spin-up.
// Re-reconcile inbound listeners whenever the persisted connection
// store changes. The operator adding a new VTA, forgetting an
// existing one, or switching the active doesn't actually trigger the
// connection map keys to change for the switch case — but
// chrome.storage.onChanged fires on any value change. Comparing the
// previous and current vtaDid lists keeps us from spamming the
// offscreen on no-op changes (like the active-VTA flip).
let _lastInboundVtaDids: string[] = [];
let _lastActiveVtaDid: string | null = null;

/**
 * Give every onboarded agent an inbox, for wallets that predate the map.
 *
 * Two sources, both already on disk, so this costs no network and can run on
 * every worker spin-up:
 *
 *  - The **legacy single setting.** Before inboxes were per-agent there was
 *    one `mediatorDid` for the whole wallet. An `operator` one was a person's
 *    choice and is carried over to the ACTIVE agent — the one they were
 *    looking at when they typed it. Anything else is dropped rather than
 *    spread across every agent: it was most likely the removed hardcoded demo
 *    relay, which `setSettings` used to persist as though it had been chosen
 *    (it merged the *defaulted* settings and wrote them back, so any unrelated
 *    write — the passkey lock, the TSP toggle — froze the default into a value
 *    nobody picked).
 *  - The **persisted connection**, which carries each agent's advertised
 *    mediator from onboarding.
 *
 * `inboxToAdopt` decides per agent, so an operator pin is never overwritten
 * and an agent-sourced entry is not re-adopted on every boot.
 */
async function adoptMissingInboxes(vtaDids: readonly string[]): Promise<void> {
  const settings = await getSettings();
  const advertised = await readAgentMediatorDids();

  // One-time carry-over of the legacy wallet-wide setting.
  if (settings.mediatorDid || settings.mediatorDidSource) {
    const activeVtaDid = await readActiveVtaDid();
    if (settings.mediatorDidSource === "operator" && settings.mediatorDid && activeVtaDid) {
      await setInbox(activeVtaDid, { did: settings.mediatorDid, source: "operator" });
      console.info("[pnm inbound] carried the pinned relay over to", activeVtaDid);
    }
    // Clear the legacy keys either way, so this runs once.
    await clearLegacyInbox();
  }

  const current = await getSettings();
  for (const vtaDid of vtaDids) {
    const adopt = inboxToAdopt(inboxFor(current, vtaDid) ?? {}, advertised[vtaDid]);
    if (adopt) {
      await setInbox(vtaDid, { did: adopt, source: "agent" });
      console.info("[pnm inbound] inbox adopted from agent:", vtaDid, "→", adopt);
    } else if (!inboxFor(current, vtaDid) && !advertised[vtaDid]) {
      // Neither an inbox nor anything to adopt: said out loud, because the
      // alternative is an agent that silently cannot reach this wallet and a
      // boot that looks like it did its job. Refreshing that agent's
      // transports re-resolves its DID document and fills the connection in.
      console.warn(
        "[pnm inbound]",
        vtaDid,
        "has no inbox relay and advertises none to adopt — it cannot reach this wallet.",
      );
    }
  }
}

async function startInboundListener(): Promise<void> {
  // Multi-VTA: ship the full list of onboarded VTAs. The offscreen
  // reconciles — one warm inbox session per holder identity. Empty
  // list closes any stale listeners (post-wipe / no-VTA state) but is
  // otherwise a no-op.
  const vtaDids = (await readAllVtaDids()).sort();
  _lastInboundVtaDids = vtaDids;

  await adoptMissingInboxes(vtaDids);

  // Seed _lastActiveVtaDid too — otherwise the first chrome.storage
  // onChanged callback would see _lastActiveVtaDid=null and emit a
  // spurious connectionchanged.
  _lastActiveVtaDid = await readActiveVtaDid();
  await ensureOffscreenDocument();
  await chrome.runtime.sendMessage({
    target: OFFSCREEN_TARGET,
    type: OFFSCREEN_START_INBOUND,
    vtaDids,
    activeVta: await didResolverVta(),
  });
}
void startInboundListener();

/**
 * The agent the offscreen document resolves host-named DIDs through
 * (`vta/dids/resolve`, SEC-4045): the active one, or `null` with none — then
 * the offscreen falls back to its guarded local resolver.
 */
async function didResolverVta(): Promise<DidResolverVta | null> {
  const conn = await readActiveConnectionRaw();
  if (!conn) return null;
  // The mediators this agent is reached through: never resolved by it.
  const mediatorDids = [conn.mediatorDid, conn.tspMediatorDid].filter(
    (d): d is string => typeof d === "string" && d.length > 0,
  );
  return {
    vtaDid: conn.vtaDid,
    ...(conn.restBaseUrl ? { restBaseUrl: conn.restBaseUrl } : {}),
    ...(mediatorDids.length ? { mediatorDids } : {}),
  };
}
chrome.storage.onChanged.addListener((changes, areaName) => {
  if (areaName !== "local") return;
  const change = changes["pnm-connection/v3"];
  if (!change) return;
  const next = parseAllVtaDids(change.newValue).sort();
  const nextActive = parseActiveVtaDid(change.newValue);
  const sameList =
    next.length === _lastInboundVtaDids.length &&
    next.every((v, i) => v === _lastInboundVtaDids[i]);
  const sameActive = nextActive === _lastActiveVtaDid;

  // Broadcast on EITHER list change (add/forget VTA) or active-VTA
  // switch — RP pages that pinned login state to a particular holder
  // DID need to know when the active changed, even if the set of
  // onboarded VTAs didn't. Reconcile is only needed on list changes.
  if (!sameActive) {
    _lastActiveVtaDid = nextActive;
    void broadcastWalletEvent("connectionchanged");
  }
  if (sameList) {
    // The set is unchanged but the active agent may not be: tell the offscreen
    // which agent resolves DIDs now, without re-running the inbound reconcile.
    if (!sameActive) {
      void (async () => {
        await ensureOffscreenDocument();
        await chrome.runtime.sendMessage({
          target: OFFSCREEN_TARGET,
          type: OFFSCREEN_SET_DID_RESOLVER,
          activeVta: await didResolverVta(),
        });
      })();
    }
    return;
  }
  _lastInboundVtaDids = next;
  if (sameActive) {
    // List changed but active didn't — still fire connectionchanged
    // so RPs see e.g. a Forget of a non-active VTA.
    void broadcastWalletEvent("connectionchanged");
  }
  void (async () => {
    await ensureOffscreenDocument();
    await chrome.runtime.sendMessage({
      target: OFFSCREEN_TARGET,
      type: OFFSCREEN_START_INBOUND,
      vtaDids: next,
      activeVta: await didResolverVta(),
    });
  })();
});

// ─── Offscreen document lifecycle ───
// One offscreen document per extension; create it lazily on first DIDComm
// login and reuse it thereafter.
let creatingOffscreen: Promise<void> | null = null;
async function ensureOffscreenDocument(): Promise<void> {
  // The in-flight creation is checked before `hasDocument()`, and again after
  // it. `hasDocument()` turns true as soon as creation starts — before the
  // document has loaded and registered its `onMessage` listener — so a caller
  // that trusted it returned early and sent into a document with no receiver
  // ("Could not establish connection. Receiving end does not exist."), losing
  // e.g. the boot-time START_INBOUND and leaving every inbox dark. The second
  // check covers a creation that began while `hasDocument()` was answering.
  if (creatingOffscreen) return creatingOffscreen;
  const exists = await chrome.offscreen.hasDocument();
  if (creatingOffscreen) return creatingOffscreen;
  if (exists) return;
  creatingOffscreen = chrome.offscreen
    .createDocument({
      url: "offscreen.html",
      reasons: [chrome.offscreen.Reason.WORKERS],
      justification:
        "Run the DIDComm mediator session (WebSocket + did:webvh resolution) for wallet login.",
    })
    .finally(() => {
      creatingOffscreen = null;
    });
  await creatingOffscreen;
}

// A port is the only reliable way for the offscreen document to reach this
// worker. `chrome.runtime.sendMessage` from an offscreen document does not
// dependably START a terminated MV3 service worker: the send resolves nowhere,
// nothing is thrown, and the caller's await hangs forever. That is exactly how
// a consent request went missing — arriving, verifying, de-duplicating, being
// acked to the mediator, and then vanishing with no prompt and no error, while
// the identical message dispatched by hand from the console (with the worker
// already awake) prompted correctly.
//
// `chrome.runtime.connect` does start the worker, and an open port keeps it
// alive for the connection's lifetime — which also covers the second half of
// the problem: `requestTaskConsent` awaits a human decision that can take
// minutes, far past the ~30s idle teardown, with the resolver held in memory.
//
// The listener body is deliberately empty. Accepting the connection is the
// entire purpose; there is no protocol here.
// ─── Pending-approval surface ───
//
// A prompt window that must appear at an arbitrary moment is the least reliable
// thing this extension can attempt: it needs a live service worker, a live
// offscreen document, and a promise chain spanning both, on a runtime that is
// free to kill either. Every failure we chased came from that.
//
// A badge does not. It is derived from durable state, so it is correct after
// any teardown, and it gives the user a way IN rather than depending on a
// window finding its way OUT. The window remains the fast path; this is the
// floor beneath it.
//
// Read from the same durable record the inbound path writes before it acks the
// mediator (`pending.ts`), so the badge cannot claim a request the recipient
// never durably held — nor miss one it did.
/**
 * The rooms a page may write to without asking right now ("while this room is
 * open", `room-session-grant.ts`), by name where known. While any is, the
 * action says so — a tooltip naming them always, and LIVE on the badge unless
 * an approval is waiting.
 */
let liveSessionRooms: string[] = [];

async function refreshPendingBadge(): Promise<void> {
  try {
    await chrome.action.setTitle({
      title:
        liveSessionRooms.length > 0
          ? `VTA Wallet — sending without asking while open in: ${liveSessionRooms.join(", ")}`
          : "VTA Wallet",
    });
    const pending = await listPendingInbound(new IndexedDBKVStore());
    const waiting = pending.filter((p: { isApprover: boolean }) => p.isApprover).length;
    if (waiting > 0) {
      await chrome.action.setBadgeText({ text: String(waiting) });
      await chrome.action.setBadgeBackgroundColor({ color: "#8B1A1A" });
      return;
    }
    // Above an offer: writing without asking is the member's own standing
    // choice, and they must be able to see it is on.
    if (liveSessionRooms.length > 0) {
      await chrome.action.setBadgeText({ text: "LIVE" });
      await chrome.action.setBadgeBackgroundColor({ color: "#1E7B3A" });
      return;
    }
    // Below an approval, never beside it: a room offer waits for the member,
    // where an approval holds up an operation. Its own colour, so the two are
    // not read as one count. Written by the last offers listing for the
    // active agent (`ROOM_OFFERS_OPEN_KEY`).
    const offers = await openRoomOffersForActive();
    await chrome.action.setBadgeText({ text: offers > 0 ? String(offers) : "" });
    if (offers > 0) await chrome.action.setBadgeBackgroundColor({ color: "#1F5FAD" });
  } catch (err) {
    // Never let a cosmetic surface break a wake path.
    console.warn("[pnm consent] could not refresh the pending badge:", err);
  }
}

// Every wake is a chance to be correct: startup, a consent port opening, a push
// doorbell. Idempotent and cheap, so running it often costs nothing and means
// no single missed call leaves the badge lying.
void refreshPendingBadge();

// A room-file transfer runs between the console and the offscreen document.
// This worker is not part of it, but every extension context receives the
// port, this one included — and it must leave it alone. **`port.disconnect()`
// from any one receiver closes the whole channel**: the console's end hears
// it at once while the offscreen document, never told, carries on with a
// transfer nobody is reading. This worker used to "let it go at once", and
// every console download failed 1–2 ms after it began, with no message heard
// ("the wallet's background document closed before the transfer finished").
//
// A receiver that merely goes away — this worker idling out, a document
// unloading — only drops itself, so ignoring the port is safe. What holding it
// costs is the case the old line was guarding: an offscreen document that dies
// mid-transfer is not heard of while this worker still holds its end. The
// console's stall timeout covers that (`TRANSFER_STALL_MS`, room-files.ts).
//
// So there is deliberately no `onConnect` listener for ROOM_FILES_PORT here.

// ── Data rooms for a page (P7b) ─────────────────────────────────────────────
//
// `window.vtaWallet.rooms.*`. The gates — the page is the community's portal by
// its DID document, the member shared the room with it, and a write is
// confirmed — are `room-page-background.ts`; this wires them to the browser.
// VTI `data-rooms-files.md` §8.5.

/** Raise a room prompt (share, write or accept an offer) and wait. Closed or unopened is a denial. */
async function requestRoomConsent(
  view: RoomShareConsentView | RoomWriteConsentView | RoomOfferConsentView,
): Promise<{ approved: boolean; selectedRooms?: string[]; reactionGrant?: boolean; sessionGrant?: boolean }> {
  const consentId = crypto.randomUUID();
  await chrome.storage.session.set({ [`${ROOM_CONSENT_PREFIX}${consentId}`]: view });
  // A reaction grant is honoured only from a prompt that offered one.
  const offersGrant = view.kind === "write" && "reaction" in view.what && view.what.grant !== undefined;
  // So is a session grant ("while this room is open").
  const offersSession =
    view.kind === "write" && ("message" in view.what || "reaction" in view.what) && view.what.session !== undefined;
  const url = `${chrome.runtime.getURL("confirm.html")}?cid=${consentId}&kind=room`;
  const bounds = await consentWindowBounds(view.kind === "share" ? 640 : 560);
  return new Promise((resolve) => {
    let settled = false;
    const settle = (approved: boolean, selectedRooms?: string[], reactionGrant?: boolean, sessionGrant?: boolean) => {
      if (settled) return;
      settled = true;
      pendingConsents.delete(consentId);
      void chrome.storage.session.remove(`${ROOM_CONSENT_PREFIX}${consentId}`);
      resolve(
        approved
          ? {
              approved: true,
              ...(selectedRooms ? { selectedRooms } : {}),
              ...(offersGrant && reactionGrant === true ? { reactionGrant: true } : {}),
              ...(offersSession && sessionGrant === true ? { sessionGrant: true } : {}),
            }
          : { approved: false },
      );
    };
    pendingConsents.set(
      consentId,
      (approved, _remember, _prf, _did, selectedRooms, _credential, _ballot, reactionGrant, sessionGrant) =>
        settle(approved, selectedRooms, reactionGrant, sessionGrant),
    );
    openConsentWindow({ url, bounds, deny: () => settle(false), tag: "[pnm rooms]", what: "room window" });
  });
}

// ── A community's offers of its rooms ───────────────────────────────────────
//
// The console's Offers section and a community's own portal both come here
// (`room-offers-background.ts`); every accept is confirmed in the wallet's own
// window first, and the work runs in the offscreen document.

/** `chrome.storage.local`: how many offers wait, for which agent — the badge's count. */
const ROOM_OFFERS_OPEN_KEY = "room-offers-open";

async function openRoomOffersForActive(): Promise<number> {
  const stored = (await chrome.storage.local.get(ROOM_OFFERS_OPEN_KEY))[ROOM_OFFERS_OPEN_KEY] as
    | { vtaDid?: unknown; count?: unknown }
    | undefined;
  if (!stored || typeof stored.count !== "number" || stored.count <= 0) return 0;
  const active = await readActiveConnection();
  return active.ok && active.conn.vtaDid === stored.vtaDid ? stored.count : 0;
}

async function activeOffersVta(): Promise<
  { ok: true; vta: { vtaDid: string; restBaseUrl?: string } } | { ok: false; error: string }
> {
  const active = await readActiveConnection();
  if (!active.ok) return { ok: false, error: active.error };
  return {
    ok: true,
    vta: { vtaDid: active.conn.vtaDid, ...(active.conn.restBaseUrl ? { restBaseUrl: active.conn.restBaseUrl } : {}) },
  };
}

const roomOffers = new RoomOffers({
  active: activeOffersVta,
  async offscreen(vta, params) {
    await ensureOffscreenDocument();
    const reply = (await chrome.runtime.sendMessage({
      target: OFFSCREEN_TARGET,
      type: OFFSCREEN_ROOM_OFFERS,
      vtaDid: vta.vtaDid,
      ...(vta.restBaseUrl ? { restBaseUrl: vta.restBaseUrl } : {}),
      params,
    })) as OffscreenRoomOffersResponse | undefined;
    return reply ?? { ok: false, error: "the offscreen document did not answer", code: "walletUnavailable" };
  },
  canReach: (url) => hasOriginPermission(url),
  prompt: requestRoomConsent,
  async rememberNames(vtaDid, communityDid, names) {
    const key = roomNamesKey(vtaDid, communityDid);
    const remembered = (await chrome.storage.local.get(key))[key];
    await chrome.storage.local.set({ [key]: mergeRoomNames(remembered, names, Date.now()) });
  },
  async setOpenCount(vtaDid, count) {
    await chrome.storage.local.set({ [ROOM_OFFERS_OPEN_KEY]: { vtaDid, count } });
    await refreshPendingBadge();
  },
  now: () => Date.now(),
});

const roomPageGates = new RoomPageGates({
  offers: roomOffers,
  async active(origin) {
    const active = await siteConnection(origin);
    if (!active.ok) return { ok: false, error: active.error, code: "notConnected" };
    return {
      ok: true,
      vta: { vtaDid: active.conn.vtaDid, ...(active.conn.restBaseUrl ? { restBaseUrl: active.conn.restBaseUrl } : {}) },
    };
  },
  async offscreen(vta, params) {
    await ensureOffscreenDocument();
    const reply = (await chrome.runtime.sendMessage({
      target: OFFSCREEN_TARGET,
      type: OFFSCREEN_ROOMS_PAGE,
      vtaDid: vta.vtaDid,
      ...(vta.restBaseUrl ? { restBaseUrl: vta.restBaseUrl } : {}),
      params,
    })) as OffscreenRoomsPageResponse | undefined;
    return reply ?? { ok: false, error: "the offscreen document did not answer", code: "walletUnavailable" };
  },
  canReach: (url) => hasOriginPermission(url),
  async loadGrants(origin, vtaDid) {
    const key = grantsKey(origin, vtaDid);
    const stored = (await chrome.storage.local.get(key))[key];
    return Array.isArray(stored) ? (stored as RoomGrant[]) : [];
  },
  async saveGrants(origin, vtaDid, grants) {
    const key = grantsKey(origin, vtaDid);
    if (grants.length === 0) await chrome.storage.local.remove(key);
    else await chrome.storage.local.set({ [key]: grants });
  },
  async loadRoomNames(vtaDid, hostDid) {
    const key = roomNamesKey(vtaDid, hostDid);
    return (await chrome.storage.local.get(key))[key];
  },
  async saveRoomNames(vtaDid, hostDid, names) {
    await chrome.storage.local.set({ [roomNamesKey(vtaDid, hostDid)]: names });
  },
  prompt: requestRoomConsent,
  async openTransfer() {
    await ensureOffscreenDocument();
    return chrome.runtime.connect({ name: ROOM_FILES_PORT }) as unknown as PortLike;
  },
  sessionsChanged(rows) {
    liveSessionRooms = rows.map((r) => r.roomLabel ?? r.roomId);
    void refreshPendingBadge();
  },
  now: () => Date.now(),
});

/**
 * The document a page call or port came from, as the browser reports it. Only a
 * tab's document with an id can hold a session grant ("while this room is open").
 */
function pageSessionOf(sender: chrome.runtime.MessageSender | undefined): PageSession | undefined {
  const tabId = sender?.tab?.id;
  const documentId = (sender as { documentId?: unknown } | undefined)?.documentId;
  return typeof tabId === "number" && typeof documentId === "string" && documentId.length > 0
    ? { tabId, documentId }
    : undefined;
}

// A tab closing ends its session grants at once, whatever its ports do.
chrome.tabs.onRemoved.addListener((tabId) => roomPageGates.sessions.endForTab(tabId));
// A share revoked, forgotten or replaced ends the session grants that rode on it.
chrome.storage.onChanged.addListener((changes, areaName) => {
  if (areaName !== "local") return;
  if (Object.keys(changes).some((k) => k.startsWith(ROOM_GRANTS_PREFIX))) void roomPageGates.reviewSessionGrants();
});

// ── A page's `window.vtaWallet.directory` ───────────────────────────────────
//
// Publishing the member's directory card from the community's portal. The
// gates — the page is the portal by the community's DID document, the member is
// one of the wallet's identities there, and the person approves every value in
// the wallet's own window — are `directory-page.ts`; this wires them up.

/** Raise a directory prompt — publish, marks access, a credential to present —
 *  and wait. Closed or unopened is a denial. */
async function requestDirectoryConsent(
  view: DirectoryConsentView,
): Promise<{ approved: boolean; selectedCredential?: string }> {
  const consentId = crypto.randomUUID();
  await chrome.storage.session.set({ [`${DIRECTORY_CONSENT_PREFIX}${consentId}`]: view });
  const url = `${chrome.runtime.getURL("confirm.html")}?cid=${consentId}&kind=directory`;
  const bounds = await consentWindowBounds(620);
  return new Promise((resolve) => {
    let settled = false;
    const settle = (approved: boolean, selectedCredential?: string) => {
      if (settled) return;
      settled = true;
      pendingConsents.delete(consentId);
      void chrome.storage.session.remove(`${DIRECTORY_CONSENT_PREFIX}${consentId}`);
      resolve(approved ? { approved: true, ...(selectedCredential ? { selectedCredential } : {}) } : { approved: false });
    };
    pendingConsents.set(consentId, (approved, _remember, _prf, _did, _rooms, selectedCredential) =>
      settle(approved, selectedCredential),
    );
    openConsentWindow({ url, bounds, deny: () => settle(false), tag: "[pnm directory]", what: "directory window" });
  });
}

const directoryPageGates = new DirectoryPageGates({
  async active(origin) {
    const active = await siteConnection(origin);
    if (!active.ok) return { ok: false, error: active.error, code: "notConnected" };
    return {
      ok: true,
      vta: { vtaDid: active.conn.vtaDid, ...(active.conn.restBaseUrl ? { restBaseUrl: active.conn.restBaseUrl } : {}) },
    };
  },
  async offscreen(vta, params) {
    await ensureOffscreenDocument();
    const reply = (await chrome.runtime.sendMessage({
      target: OFFSCREEN_TARGET,
      type: OFFSCREEN_DIRECTORY_PAGE,
      vtaDid: vta.vtaDid,
      ...(vta.restBaseUrl ? { restBaseUrl: vta.restBaseUrl } : {}),
      params,
    })) as OffscreenDirectoryPageResponse | undefined;
    return reply ?? { ok: false, error: "the offscreen document did not answer", code: "walletUnavailable" };
  },
  canReach: (url) => hasOriginPermission(url),
  prompt: requestDirectoryConsent,
  // The member's leave for a community's portal to show their marks: asked
  // once, kept until they withdraw it (manager → People).
  async marksGrant(scope) {
    const key = marksGrantKey(scope);
    const got = (await chrome.storage.local.get(key)) as Record<string, unknown>;
    return (got[key] as MarksGrant | undefined) ?? null;
  },
  async saveMarksGrant(grant) {
    await chrome.storage.local.set({ [marksGrantKey(grant)]: grant });
  },
  now: () => Date.now(),
});

// ── A page's `window.vtaWallet.notifications` ───────────────────────────────
//
// The member's held notifications of the events programme's kinds, for the
// community's portal, and answering an invitation only the member's own key
// may answer. The gates are `notifications-page.ts`; this wires them up.

/** Raise an invitation prompt and wait. Closed or unopened is a denial. */
async function requestNotificationConsent(
  view: NotificationAnswerConsentView,
): Promise<{ approved: boolean; answerText?: string }> {
  const consentId = crypto.randomUUID();
  await chrome.storage.session.set({ [`${NOTIFICATION_CONSENT_PREFIX}${consentId}`]: view });
  const url = `${chrome.runtime.getURL("confirm.html")}?cid=${consentId}&kind=notification`;
  const bounds = await consentWindowBounds(460);
  return new Promise((resolve) => {
    let settled = false;
    const settle = (approved: boolean, answerText?: string) => {
      if (settled) return;
      settled = true;
      pendingConsents.delete(consentId);
      void chrome.storage.session.remove(`${NOTIFICATION_CONSENT_PREFIX}${consentId}`);
      resolve(approved ? { approved: true, ...(answerText !== undefined ? { answerText } : {}) } : { approved: false });
    };
    pendingConsents.set(consentId, (approved, _remember, _prf, _did, _rooms, _credential, _ballot, _reaction, _session, text) =>
      settle(approved, text),
    );
    openConsentWindow({ url, bounds, deny: () => settle(false), tag: "[pnm notifications]", what: "invitation window" });
  });
}

const notificationsPageGates = new NotificationsPageGates({
  async active(origin) {
    const active = await siteConnection(origin);
    if (!active.ok) return { ok: false, error: active.error, code: "notConnected" };
    return {
      ok: true,
      vta: { vtaDid: active.conn.vtaDid, ...(active.conn.restBaseUrl ? { restBaseUrl: active.conn.restBaseUrl } : {}) },
    };
  },
  async offscreen(vta, params) {
    await ensureOffscreenDocument();
    const reply = (await chrome.runtime.sendMessage({
      target: OFFSCREEN_TARGET,
      type: OFFSCREEN_NOTIFICATIONS_PAGE,
      vtaDid: vta.vtaDid,
      ...(vta.restBaseUrl ? { restBaseUrl: vta.restBaseUrl } : {}),
      params,
    })) as OffscreenNotificationsPageResponse | undefined;
    return reply ?? { ok: false, error: "the offscreen document did not answer", code: "walletUnavailable" };
  },
  canReach: (url) => hasOriginPermission(url),
  prompt: requestNotificationConsent,
  now: () => Date.now(),
});

// ── A page's `window.vtaWallet.git` ─────────────────────────────────────────
//
// Linking or unlinking the member's forge account from the community's portal.
// The gates — the page is the portal by the community's DID document, the
// member is one of the wallet's identities there, and the person approves in
// the wallet's own window — are `git-page.ts`; this wires them up.

/** Raise a git prompt and wait. Closed or unopened is a denial. */
async function requestGitConsent(view: GitConsentView): Promise<{ approved: boolean }> {
  const consentId = crypto.randomUUID();
  await chrome.storage.session.set({ [`${GIT_CONSENT_PREFIX}${consentId}`]: view });
  const url = `${chrome.runtime.getURL("confirm.html")}?cid=${consentId}&kind=git`;
  const bounds = await consentWindowBounds(view.kind === "authorise" ? 460 : 520);
  return new Promise((resolve) => {
    let settled = false;
    const settle = (approved: boolean) => {
      if (settled) return;
      settled = true;
      pendingConsents.delete(consentId);
      void chrome.storage.session.remove(`${GIT_CONSENT_PREFIX}${consentId}`);
      resolve({ approved });
    };
    pendingConsents.set(consentId, (approved) => settle(approved));
    openConsentWindow({ url, bounds, deny: () => settle(false), tag: "[pnm git]", what: "git window" });
  });
}

const gitPageGates = new GitPageGates({
  async active(origin) {
    const active = await siteConnection(origin);
    if (!active.ok) return { ok: false, error: active.error, code: "notConnected" };
    return {
      ok: true,
      vta: { vtaDid: active.conn.vtaDid, ...(active.conn.restBaseUrl ? { restBaseUrl: active.conn.restBaseUrl } : {}) },
    };
  },
  async offscreen(vta, params) {
    await ensureOffscreenDocument();
    const reply = (await chrome.runtime.sendMessage({
      target: OFFSCREEN_TARGET,
      type: OFFSCREEN_GIT_PAGE,
      vtaDid: vta.vtaDid,
      ...(vta.restBaseUrl ? { restBaseUrl: vta.restBaseUrl } : {}),
      params,
    })) as OffscreenGitPageResponse | undefined;
    return reply ?? { ok: false, error: "the offscreen document did not answer", code: "walletUnavailable" };
  },
  canReach: (url) => hasOriginPermission(url),
  prompt: requestGitConsent,
  async openForge(url) {
    await chrome.tabs.create({ url });
  },
  now: () => Date.now(),
});

// ── A page's `window.vtaWallet.elections` ───────────────────────────────────
//
// A member's elections from the community's portal: list, show, take a ticket,
// vote. The gates — the page is the portal by the community's DID document, the
// member is one of the wallet's identities there, a ticket or a ballot is
// decided in the wallet's own window, and the page never sees a choice — are
// `elections-page.ts`; this wires them up.

/** Election windows still on screen, by consent id. A ballot window stays open
 *  after its decision to show the cast's progress; it leaves this set when it
 *  closes, and its progress key goes with it. */
const openElectionWindows = new Set<string>();

/** Raise an election window and wait for its decision. Closed or unopened is a
 *  denial. A ballot window may stay open after deciding (`consent-result.ts`
 *  `keepOpen`): its closing later settles nothing — the consent is settled — and
 *  only ends its progress, never the cast. */
async function requestElectionConsent(
  view: ElectionConsentView,
): Promise<{ approved: boolean; ballot?: unknown; window?: string }> {
  const consentId = crypto.randomUUID();
  await chrome.storage.session.set({ [`${ELECTION_CONSENT_PREFIX}${consentId}`]: view });
  const url = `${chrome.runtime.getURL("confirm.html")}?cid=${consentId}&kind=election`;
  const bounds = await consentWindowBounds(view.kind === "cast" || view.kind === "check" ? 460 : 640);
  openElectionWindows.add(consentId);
  return new Promise((resolve) => {
    let settled = false;
    const settle = (approved: boolean, ballot?: unknown) => {
      if (settled) return;
      settled = true;
      pendingConsents.delete(consentId);
      void chrome.storage.session.remove(`${ELECTION_CONSENT_PREFIX}${consentId}`);
      resolve(approved && ballot !== undefined ? { approved, ballot, window: consentId } : { approved });
    };
    pendingConsents.set(consentId, (approved, _remember, _prf, _did, _rooms, _credential, ballot) => settle(approved, ballot));
    openConsentWindow({
      url,
      bounds,
      // Called when the window is gone (or never opened), settled or not.
      deny: () => {
        openElectionWindows.delete(consentId);
        void chrome.storage.session.remove(`${ELECTION_PROGRESS_PREFIX}${consentId}`);
        settle(false);
      },
      tag: "[pnm elections]",
      what: "election window",
    });
  });
}

/** `chrome.storage.local` key prefix for when this wallet took a ticket. A
 *  time, never a choice: it lets the ballot window warn a vote straight after. */
const ELECTION_TICKET_PREFIX = "election-ticket:";

/** `chrome.storage.local` key prefix for a vote this wallet cast: when, and the
 *  ballot box's outcome and board entry — never a choice. Only the wallet's own
 *  ballot window reads it; the page is never told. */
const ELECTION_VOTE_PREFIX = "election-vote:";

/** `chrome.storage.local` key prefix for the party a member chose to present
 *  their membership of, to read an election put to that party's members
 *  (VTI-VOT-015, VTI-VOT-016). The party's DID only — never the credential: the
 *  community learnt the membership when it was first presented, so later reads
 *  of the same election present it without asking again. */
const ELECTION_DISCLOSED_PREFIX = "election-disclosed:";

const electionsPageGates = new ElectionsPageGates({
  async active(origin) {
    const active = await siteConnection(origin);
    if (!active.ok) return { ok: false, error: active.error, code: "notConnected" };
    return {
      ok: true,
      vta: { vtaDid: active.conn.vtaDid, ...(active.conn.restBaseUrl ? { restBaseUrl: active.conn.restBaseUrl } : {}) },
    };
  },
  async offscreen(vta, params) {
    await ensureOffscreenDocument();
    const reply = (await chrome.runtime.sendMessage({
      target: OFFSCREEN_TARGET,
      type: OFFSCREEN_ELECTIONS_PAGE,
      vtaDid: vta.vtaDid,
      ...(vta.restBaseUrl ? { restBaseUrl: vta.restBaseUrl } : {}),
      params,
    })) as OffscreenElectionsPageResponse | undefined;
    return reply ?? { ok: false, error: "the offscreen document did not answer", code: "walletUnavailable" };
  },
  canReach: (url) => hasOriginPermission(url),
  prompt: requestElectionConsent,
  async ticketTakenAt(key) {
    const k = `${ELECTION_TICKET_PREFIX}${key}`;
    const v = (await chrome.storage.local.get(k))[k];
    return typeof v === "number" ? v : undefined;
  },
  async rememberTicket(key, at) {
    await chrome.storage.local.set({ [`${ELECTION_TICKET_PREFIX}${key}`]: at });
  },
  async progress(window, state) {
    if (!openElectionWindows.has(window)) return false;
    await chrome.storage.session.set({ [`${ELECTION_PROGRESS_PREFIX}${window}`]: state });
    return true;
  },
  async votedAt(key) {
    const k = `${ELECTION_VOTE_PREFIX}${key}`;
    const v = (await chrome.storage.local.get(k))[k] as Partial<RememberedVote> | undefined;
    return v && typeof v.at === "number" && typeof v.status === "string"
      ? { at: v.at, status: v.status, ...(typeof v.leafIndex === "number" ? { leafIndex: v.leafIndex } : {}) }
      : undefined;
  },
  async rememberVote(key, vote) {
    await chrome.storage.local.set({ [`${ELECTION_VOTE_PREFIX}${key}`]: vote });
  },
  async disclosedFor(key) {
    const k = `${ELECTION_DISCLOSED_PREFIX}${key}`;
    const v = (await chrome.storage.local.get(k))[k];
    return typeof v === "string" ? v : undefined;
  },
  async rememberDisclosure(key, memberOf) {
    await chrome.storage.local.set({ [`${ELECTION_DISCLOSED_PREFIX}${key}`]: memberOf });
  },
  now: () => Date.now(),
});

// One file transfer from a page. The origin is the port's browser-attested one;
// a port from an extension page is not a page's and is refused.
chrome.runtime.onConnect.addListener((port) => {
  if (port.name !== ROOM_FILES_PAGE_PORT) return;
  const origin = port.sender ? attestedOrigin(port.sender) : undefined;
  if (!origin || !port.sender?.tab || isExtensionPageSender(port.sender)) {
    port.disconnect();
    return;
  }
  roomPageGates.servePort(port as unknown as PortLike, origin);
});

// One page's watch on one room (`rooms.watch`). The origin is the port's
// browser-attested one; a port from an extension page is not a page's and is refused.
chrome.runtime.onConnect.addListener((port) => {
  if (port.name !== ROOM_WATCH_PAGE_PORT) return;
  const origin = port.sender ? attestedOrigin(port.sender) : undefined;
  if (!origin || !port.sender?.tab || isExtensionPageSender(port.sender)) {
    port.disconnect();
    return;
  }
  roomPageGates.serveWatchPort(port as unknown as PortLike, origin, pageSessionOf(port.sender));
});

// A watched room moved (`rooms/keys/changed/0.1`), as the offscreen document
// received it from the member's VTA. Taken only from the offscreen document
// itself — a content script carries this extension's id too — and passed on
// only to a page that armed that watch. Never answered.
chrome.runtime.onMessage.addListener((message, sender) => {
  const m = message as Partial<RuntimeRoomsKeysChanged> | undefined;
  if (m?.type !== RUNTIME_ROOMS_KEYS_CHANGED || typeof m.vtaDid !== "string" || !m.signal) return false;
  if (sender.tab !== undefined || sender.url !== chrome.runtime.getURL("offscreen.html")) return false;
  roomPageGates.deliverRoomSignal(m.vtaDid, m.signal);
  return false;
});

chrome.runtime.onConnect.addListener((port) => {
  if (port.name !== CONSENT_KEEPALIVE_PORT) return;
  // A consent port opening means a request was just durably recorded; a
  // disconnect means the interaction ended. Both change the count.
  void refreshPendingBadge();
  port.onDisconnect.addListener(() => {
    void refreshPendingBadge();
    // Nothing to clean up — the port exists only to hold the worker awake.
  });
});

// ─── Consent coordination ───
// A login request opens a consent popup and parks here until the popup
// reports the user's decision (or is closed, which counts as a denial).
const pendingConsents = new Map<string, ConsentDecision>();

/**
 * Size a consent popup as wide as the display sensibly allows.
 *
 * These are `type: "popup"` windows, not the action popup, so the ~800px cap
 * does not apply — the only real limit is the screen. An MV3 service worker has
 * no `screen`/`window`, so the focused browser window's own bounds stand in for
 * the display; if even that is unavailable we fall back to the old 480px, which
 * is narrow but never wrong.
 *
 * Width is not cosmetic here: the destructive task sheet asks the operator to
 * eyeball a change diff and match a digest, and a prompt that wraps or clips the
 * thing being compared is a prompt that encourages approving without reading
 * (R7.2).
 */
async function consentWindowBounds(
  height: number,
  /** A narrower cap, for a window whose content is a single short column
   *  (the sign-in window) and would otherwise sit in a sea of ground. */
  maxWidth = 1100,
): Promise<{ width: number; height: number; left?: number; top?: number }> {
  const MIN_WIDTH = 480;
  // Past this, diff/digest lines stop getting easier to scan and start getting
  // harder — the eye loses the line it is on.
  const MAX_WIDTH = Math.max(MIN_WIDTH, maxWidth);
  // Keep the popup clear of the screen edges and of the OS window chrome.
  const MARGIN = 48;

  try {
    const focused = await chrome.windows.getLastFocused();
    const availWidth = focused?.width;
    const availHeight = focused?.height;
    if (!availWidth || !availHeight) return { width: MIN_WIDTH, height };

    const width = Math.max(MIN_WIDTH, Math.min(MAX_WIDTH, availWidth - MARGIN * 2));
    // Never taller than the window we measured against, or the decision buttons
    // land off-screen — an unreachable Deny button is a broken security control.
    const h = Math.max(360, Math.min(height, availHeight - MARGIN));
    const left = Math.round((focused.left ?? 0) + (availWidth - width) / 2);
    const top = Math.round((focused.top ?? 0) + Math.max(0, (availHeight - h) / 2));
    return { width, height: h, left, top };
  } catch {
    return { width: MIN_WIDTH, height };
  }
}

async function requestConsent(args: {
  origin?: string;
  /** Suppress the "remember this site" checkbox.
   *
   *  Set it whenever a grant would be meaningless or dangerous — a per-action
   *  authorization (`requestTask`, `signTrustTask`) has nothing to remember, and
   *  a checkbox that silently discards its own tick is a checkbox that lies. */
  noRemember?: boolean;
  /** Optional — login / step-up always set it, but page-initiated actions
   *  such as `vaultList()` may have no specific RP to show. When absent the
   *  popup omits the relying-party card and shows only the origin + action. */
  rpDid?: string;
  holderDid?: string;
  /** When set, the prompt frames an RP-initiated action to confirm (inbound)
   *  rather than a login. */
  action?: string;
  /**
   * M5: when set, the previously-pinned rpDid for this origin
   * — the consent prompt shows a louder warning because the
   * site is now asking for a *different* RP identity. The
   * operator has to explicitly approve the swap.
   */
  changedFromRpDid?: string;
  /** When set, the base URL previously pinned for this origin — the site's
   *  login now names a different one. Same loud treatment as an RP change. */
  changedFromBaseUrl?: string;
  /** Show that this origin is pinned to `rpDid` (and, for step-up, to this
   *  base URL): the action is allowed only because of that pairing, so the
   *  human should see it. Set by `signTrustTask` and step-up. */
  pinned?: { baseUrl?: string };
  /** Frames the prompt as a session step-up rather than a sign-in. */
  stepUp?: boolean;
  /** The `did:key` a sign-in will bind to its session. The prompt tells the
   *  user that the site gets a key that can act for them in this session.
   *  Already validated as a `did:key` by the caller. */
  sessionKey?: string;
  /** VERIFIED RP-authored reason to render (plain text, already length-capped
   *  and control-stripped by the caller). Only ever set from the step-up path,
   *  where it comes from inside the signed approve-request — never pass a
   *  page-supplied string here. */
  reason?: string;
  /** Render the first-use persona picker: this origin has no vault entry yet,
   *  so the prompt asks which identity the site should know the user as and
   *  returns the answer in `selectedDid`. */
  chooseProfile?: boolean;
  /** Offer the wallet's own identity as one of the answers, returned as
   *  {@link HOLDER_IDENTITY}. Only `login()` sets it — the proxy paths mint
   *  through a vault entry, and the holder is not one. */
  allowHolder?: boolean;
  /** The document a signature will cover, rendered for the human
   *  (`renderSignDocument`). Held in `chrome.storage.session` for the
   *  window, which keeps Approve disabled until it has shown it. */
  document?: string;
}): Promise<{ approved: boolean; remember: boolean; selectedDid?: string }> {
  const consentId = crypto.randomUUID();
  const documentKey = `${SIGN_DOCUMENT_PREFIX}${consentId}`;
  if (args.document !== undefined) {
    await chrome.storage.session.set({ [documentKey]: args.document });
  }
  const url =
    chrome.runtime.getURL("confirm.html") +
    `?cid=${consentId}` +
    (args.rpDid ? `&rpDid=${encodeURIComponent(args.rpDid)}` : "") +
    (args.origin ? `&origin=${encodeURIComponent(args.origin)}` : "") +
    (args.holderDid ? `&holder=${encodeURIComponent(args.holderDid)}` : "") +
    (args.action ? `&action=${encodeURIComponent(args.action)}` : "") +
    (args.noRemember ? `&noRemember=1` : "") +
    (args.stepUp ? `&stepUp=1` : "") +
    (args.sessionKey ? `&sessionKey=${encodeURIComponent(args.sessionKey)}` : "") +
    (args.chooseProfile ? `&chooseProfile=1` : "") +
    (args.allowHolder ? `&allowHolder=1` : "") +
    (args.document !== undefined ? `&doc=1` : "") +
    (args.reason ? `&reason=${encodeURIComponent(args.reason)}` : "") +
    (args.changedFromRpDid
      ? `&changedFrom=${encodeURIComponent(args.changedFromRpDid)}`
      : "") +
    (args.changedFromBaseUrl
      ? `&changedFromBase=${encodeURIComponent(args.changedFromBaseUrl)}`
      : "") +
    (args.pinned ? `&pinned=1` : "") +
    (args.pinned?.baseUrl ? `&pinnedBase=${encodeURIComponent(args.pinned.baseUrl)}` : "");

  // The reason card and the persona picker each need room, or the decision
  // buttons slide off-screen — and an Approve the operator has to scroll to
  // find is one they approve without reading what is above it.
  const bounds = await consentWindowBounds(
    args.document !== undefined ? 760 : args.reason ? 660 : args.chooseProfile ? 680 : 560,
  );

  return new Promise<{ approved: boolean; remember: boolean; selectedDid?: string }>((resolve) => {
    let settled = false;
    const settle = (approved: boolean, remember: boolean, selectedDid?: string) => {
      if (settled) return;
      settled = true;
      pendingConsents.delete(consentId);
      if (args.document !== undefined) void chrome.storage.session.remove(documentKey);
      resolve({ approved, remember, ...(selectedDid ? { selectedDid } : {}) });
    };
    pendingConsents.set(consentId, (approved, remember, _prf, selectedDid) =>
      settle(approved, remember, selectedDid),
    );

    // Closing the window without a decision is a denial; failing to open it
    // is one too. `openConsentWindow` owns both, and the grace that keeps a
    // decision already in flight from being overtaken by the close (VTI-40).
    openConsentWindow({
      url,
      bounds,
      deny: () => settle(false, false),
      tag: "[pnm consent]",
      what: "consent window",
    });
  });
}

// ── Persona disclosure ───────────────────────────────────────────────────────

const DISCLOSURE_CONSENT_PREFIX = "disclosure-consent:";
const PERSONA_PREVIEW = "https://trusttasks.org/spec/persona/disclosure/preview/1.0";
const PERSONA_PRESENT = "https://trusttasks.org/spec/persona/disclosure/present/1.0";

/**
 * Run one persona task as the wallet, not as the page.
 *
 * Returns the **relay** shape, not the page-facing one: this caller is the
 * wallet, and the wallet has to tell one refusal from another to drive the
 * step-up ceremony below (R3.7). Nothing here reaches the page — `handleDisclose`
 * returns prose or the presentation, and the `code`/`details` the agent sent
 * stop at this file, exactly as `handleRequestTask` narrows them off for a site.
 */
async function runPersonaTask(
  active: { vtaDid: string; restBaseUrl?: string },
  origin: string,
  type: string,
  payload: Record<string, unknown>,
): Promise<{ ok: true; result: unknown } | RelayTaskFailure> {
  await ensureOffscreenDocument();
  return (await chrome.runtime.sendMessage({
    target: OFFSCREEN_TARGET,
    type: OFFSCREEN_REQUEST_TASK,
    vtaDid: active.vtaDid,
    restBaseUrl: active.restBaseUrl,
    origin,
    params: { type, payload },
  })) as { ok: true; result: unknown } | RelayTaskFailure;
}

/**
 * A site asks the holder to share identity attributes.
 *
 * The route `requestTask` refuses. Three properties make it different from
 * running the same two tasks directly, and each is the reason this exists
 * rather than a relaxation of that refusal:
 *
 *   - **The site does not choose the face.** `verifierDid`, `purpose` and
 *     `requestedClaims` come from the page; the persona and the context come
 *     from the profile entry this wallet already holds for this origin. A site
 *     that could name the persona could ask, from a gaming page, for the
 *     holder's work identity.
 *   - **The preview never reaches the page.** It carries the claim VALUES, and
 *     handing them over before the holder has approved anything is the whole
 *     defect that closed `requestTask` to this family. The page receives the
 *     presentation the holder approved, or an error.
 *   - **The two calls are one operation here.** The gate lives between the
 *     wallet and the VTA — `present` consumes a token only `preview` mints —
 *     and letting the page hold that token would put it on the page's side of
 *     the gate. From the site's view there is one question: "may I have these
 *     claims".
 */
async function handleDisclose(req: RuntimeDiscloseRequest): Promise<RuntimeDiscloseResponse> {
  // The agent holding the identity this site signed in as.
  const active = await siteConnection(req.origin);
  if (!active.ok) return { ok: false, error: active.error };

  // Which of the holder's faces this site knows, and the context it lives in.
  // Same resolution `walletProfile` performs, so a site that has signed in
  // discloses as the identity it already signed in as — and a first-time site
  // reaches the identity chooser rather than being answered silently.
  const resolved = await resolveProfileEntry(req.origin, active.conn);
  if (!resolved.ok) return { ok: false, error: resolved.error };
  if (!resolved.entryId) {
    return {
      ok: false,
      error:
        "this site has no identity for you yet — call walletProfile() first so the " +
        "holder can choose which persona it knows them as",
    };
  }
  const binding = await personaBindingFor(req.origin, resolved.entryId, active.conn);
  if (!binding.ok) return { ok: false, error: binding.error };

  const previewed = await runPersonaTask(active.conn, req.origin, PERSONA_PREVIEW, {
    contextId: binding.contextId,
    personaDid: binding.did,
    verifierDid: req.params.verifierDid,
    ...(req.params.purpose !== undefined ? { purpose: req.params.purpose } : {}),
    ...(req.params.requestedClaims?.length
      ? { requestedClaims: req.params.requestedClaims }
      : {}),
    ...(req.params.renderer !== undefined ? { renderer: req.params.renderer } : {}),
  });
  if (!previewed.ok) return { ok: false, error: previewed.error };

  const preview = previewed.result as { previewId?: unknown } | undefined;
  if (typeof preview?.previewId !== "string") {
    // No preview means no summary, and no summary means there is nothing a
    // human could have been shown. Fail rather than fall through to `present`.
    return { ok: false, error: "the agent returned no preview; refusing to disclose" };
  }

  const consentId = crypto.randomUUID();
  await chrome.storage.session.set({
    [`${DISCLOSURE_CONSENT_PREFIX}${consentId}`]: {
      preview,
      verifierDid: req.params.verifierDid,
      ...(req.params.purpose !== undefined ? { purpose: req.params.purpose } : {}),
      contextId: binding.contextId,
      personaDid: binding.did,
    },
  });

  const approved = await raiseDisclosureConsent(consentId);
  if (!approved) return { ok: false, error: "user declined the disclosure" };

  const present = async () =>
    runPersonaTask(active.conn, req.origin, PERSONA_PRESENT, {
      contextId: binding.contextId,
      previewId: preview.previewId,
    });

  let presented = await present();

  // `release: stepUp` — the agent wants a fresh authentication bound to THIS
  // preview before it will release it (`CLAIM-TYPES.md` §3.2).
  //
  // Returned as a refusal rather than thrown, and answered here rather than
  // handed on. A page that received "Error: stepUpRequired" would be stranded
  // at the moment the holder was supposed to act, and the retry the agent
  // explicitly offered — `previewRetained: true`, the same preview, once
  // approved — would be discarded at the last hop.
  const stepUp = disclosureStepUpFrom(
    presented.ok ? undefined : presented.code,
    presented.ok ? undefined : presented.details,
  );
  if (stepUp) {
    const done = await runDisclosureStepUp(active.conn, req.origin, stepUp);
    if (!done.ok) return { ok: false, error: done.error };
    // The SAME preview. The refusal did not consume it, which is the whole
    // reason this is retryable rather than a restart.
    presented = await present();
  }

  if (!presented.ok) return { ok: false, error: presented.error };
  return { ok: true, result: (presented.result ?? {}) as DiscloseResult };
}

/**
 * Obtain the fresh approval a `release: stepUp` disclosure needs.
 *
 * Delegated to the offscreen document, and that is structural rather than
 * stylistic: verifying the agent's approve-request resolves a DID, and DID
 * resolution cannot be statically bundled into an MV3 service worker. A dynamic
 * `import()` in `background.js` is the one thing CI asserts is absent, because a
 * service worker cannot load one — so the verify and the signing live where
 * they can, and this side contributes the only thing it uniquely can, a window
 * for the human. `doApproveSessionStepUp` has exactly this shape for the same reason.
 */
async function runDisclosureStepUp(
  active: { vtaDid: string; restBaseUrl?: string },
  origin: string,
  refusal: DisclosureStepUpRequired,
): Promise<{ ok: true } | { ok: false; error: string }> {
  await ensureOffscreenDocument();
  const ask: OffscreenDisclosureStepUpRequest = {
    target: OFFSCREEN_TARGET,
    type: OFFSCREEN_DISCLOSURE_STEP_UP,
    vtaDid: active.vtaDid,
    ...(active.restBaseUrl !== undefined ? { restBaseUrl: active.restBaseUrl } : {}),
    origin,
    refusal: {
      previewId: refusal.previewId,
      previewRetained: refusal.previewRetained,
      unverifiedApproveRequest: refusal.unverifiedApproveRequest,
      // Which approve-response version the agent expects; absent from an
      // agent that names none, which is then answered 0.7.
      ...(refusal.expects !== undefined ? { expects: refusal.expects } : {}),
    },
  };
  const result = (await chrome.runtime.sendMessage(ask)) as
    | OffscreenDisclosureStepUpResponse
    | undefined;
  return result ?? { ok: false, error: "the step-up ceremony returned nothing" };
}

/**
 * Ask the holder to approve **one** disclosure, freshly.
 *
 * Two departures from `gatedConsent`, and both are the requirement rather than
 * caution:
 *
 *   - **`requestConsent` directly, so a trusted origin does not skip it.**
 *     `gatedConsent` returns `true` outright for an origin the holder ticked
 *     "remember this site" for. That is right for a login step-up and wrong
 *     here: `release: stepUp` exists to make the holder decide *each time*, and
 *     an origin-level grant that answered for them turns "each time" into
 *     "once per site" — the same failure as binding to the session, reached
 *     from a different direction.
 *   - **`noRemember`, so it cannot become one.** There is nothing to remember:
 *     the approval is bound to a single `previewId` and dies with it.
 *
 * The text comes from the **verified** context, never the unsigned refusal.
 */
async function handleDisclosureStepUpConsent(
  req: RuntimeDisclosureStepUpConsentRequest,
): Promise<RuntimeDisclosureStepUpConsentResponse> {
  const { origin, agentDid } = req;
  const context = { verifierDid: req.verifierDid, claimTypes: req.claimTypes, purpose: req.purpose };
  // `attributes`, not `facts`, and "let it leave", not "disclosure". Both words
  // are retired by `design-docs/persona-vocabulary.md` and this card is the
  // holder's own screen — the one place in this flow where they read anything.
  // `fact` was wrong twice over: it asserts a truth a self-asserted value does
  // not have, and it is already the VTC ceremony engine's word for a *verified*
  // policy input, which is very nearly the opposite.
  const what =
    context.claimTypes.length === 1
      ? context.claimTypes[0]
      : `${context.claimTypes.length} attributes (${context.claimTypes.join(", ")})`;
  const to = context.verifierDid ? ` to ${context.verifierDid}` : "";
  const why = context.purpose ? ` — they say it is for: ${context.purpose}` : "";
  const { approved } = await requestConsent({
    origin,
    rpDid: agentDid,
    noRemember: true,
    stepUp: true,
    action: "let this leave",
    reason: `Release ${what}${to}${why}. This approval covers this one departure, and nothing else.`,
  });
  return { approved };
}

/** The persona and context this origin's stored profile entry names. */
async function personaBindingFor(
  origin: string,
  entryId: string,
  conn: VaultActive,
): Promise<{ ok: true; did: string; contextId: string } | { ok: false; error: string }> {
  const listed = await handleVaultList({
    type: RUNTIME_VAULT_LIST,
    filter: { secretKind: PROFILE_SECRET_KIND, targetOriginPrefix: origin },
  }, conn);
  if (!listed.ok) return { ok: false, error: listed.error };
  const entry = listed.result.entries.find((e) => e.id === entryId);
  if (!entry?.principalDid) {
    return { ok: false, error: `vault entry ${entryId} names no persona DID` };
  }
  if (!entry.contextId) {
    return { ok: false, error: `vault entry ${entryId} names no context` };
  }
  return { ok: true, did: entry.principalDid, contextId: entry.contextId };
}

/**
 * Show the holder what would be disclosed, and wait.
 *
 * Mirrors `requestTaskConsent`, including the part that matters most: a window
 * that could not be opened settles as a DENIAL. A prompt the holder never saw
 * must not become an approval, least of all on the surface that decides who
 * learns their name.
 */
async function raiseDisclosureConsent(consentId: string): Promise<boolean> {
  const url = `${chrome.runtime.getURL("confirm.html")}?cid=${consentId}&kind=disclosure`;
  const bounds = await consentWindowBounds(680);

  return new Promise<boolean>((resolve) => {
    let settled = false;
    const settle = (approved: boolean) => {
      if (settled) return;
      settled = true;
      pendingConsents.delete(consentId);
      void chrome.storage.session.remove(`${DISCLOSURE_CONSENT_PREFIX}${consentId}`);
      resolve(approved);
    };
    pendingConsents.set(consentId, (approved: boolean) => settle(approved));

    // Closing the window is a denial here too. This surface used to register no
    // `onRemoved` at all, so a disclosure prompt closed with the X left the
    // request pending forever — the page's promise never settled and the
    // session copy of the request was never removed.
    openConsentWindow({
      url,
      bounds,
      deny: () => settle(false),
      tag: "[pnm disclose]",
      what: "disclosure window",
    });
  });
}

// ── Task-execution consent ───────────────────────────────────────────────────

/** Session-scoped store for the request the consent sheet is about to render.
 *  Too large for a query string (the effects list is the whole point), and it
 *  must not outlive the browser session. */
const TASK_CONSENT_PREFIX = "task-consent:";

/**
 * Raise the task-consent sheet for a request the offscreen has already
 * **verified** came from this device's own VTA.
 *
 * Deliberately NOT routed through `gatedConsent`. That function short-circuits
 * on origin trust, and origin trust is the wrong question here twice over: the
 * asker is the user's VTA rather than a site, and the approval authorizes one
 * specific payload rather than a standing relationship. A "remember this site"
 * tick made against a `vaultList()` prompt must never silently approve a DID
 * deactivation — **origin trust is not capability trust.**
 */
async function requestTaskConsent(
  request: TaskConsentRequestPayload,
  approver = false,
): Promise<{ approved: boolean; prfOutputB64u?: string }> {
  const consentId = crypto.randomUUID();
  await chrome.storage.session.set({ [`${TASK_CONSENT_PREFIX}${consentId}`]: request });

  // `approver=1` tells the popup this is the biometric-gated approver surface:
  // Approve must run a fresh, payload-bound WebAuthn gesture before it returns.
  const url =
    `${chrome.runtime.getURL("confirm.html")}?cid=${consentId}&kind=task` +
    (approver ? "&approver=1" : "");

  // A destructive task asks the user to match a digest, which needs room.
  const destructive = request.sideEffects === "destructive";
  const bounds = await consentWindowBounds(destructive ? 680 : 620);

  return new Promise<{ approved: boolean; prfOutputB64u?: string }>((resolve) => {
    let settled = false;
    const settle = (approved: boolean, prfOutputB64u?: string) => {
      if (settled) return;
      settled = true;
      pendingConsents.delete(consentId);
      void chrome.storage.session.remove(`${TASK_CONSENT_PREFIX}${consentId}`);
      resolve({ approved, ...(prfOutputB64u ? { prfOutputB64u } : {}) });
    };
    pendingConsents.set(consentId, (approved: boolean, _remember: boolean, prfOutputB64u?: string) =>
      settle(approved, prfOutputB64u),
    );

    // Closing the window without deciding is a denial, and so is a window that
    // could not be opened. Never assent: silence is not agreement, and a
    // task-consent prompt that timed out into an approval would be the single
    // worst bug in this system. The grace in `openConsentWindow` only lets a
    // decision the operator actually sent land first (VTI-40).
    openConsentWindow({
      url,
      bounds,
      deny: () => settle(false),
      tag: "[pnm consent]",
      what: "consent window",
    });
  });
}

/**
 * Consent with per-origin trust short-circuit. Trusted origins (the user
 * ticked "Remember this site") skip the popup entirely; otherwise the popup
 * is shown and, if approved with "remember", the origin is persisted as
 * trusted. Returns the plain boolean the callers expect.
 */
async function gatedConsent(args: {
  origin?: string;
  rpDid?: string;
  holderDid?: string;
  action?: string;
  changedFromRpDid?: string;
  changedFromBaseUrl?: string;
  pinned?: { baseUrl?: string };
  stepUp?: boolean;
  reason?: string;
  sessionKey?: string;
}): Promise<boolean> {
  // A pinned-RP change, or a sign-in that binds a session key, is always
  // asked, even for a remembered site. See `login-consent.ts`.
  if (args.origin && trustMaySkipPrompt(args) && (await isOriginTrusted(args.origin))) {
    return true;
  }
  const { approved, remember } = await requestConsent({
    ...args,
    ...(promptMayRemember(args) ? {} : { noRemember: true }),
  });
  if (approved && remember && args.origin) {
    await trustOrigin(args.origin, args.rpDid);
  }
  return approved;
}

async function handleLogin(req: RuntimeLoginRequest): Promise<RuntimeLoginResponse> {
  // Display-only DID lookup — see handleLoginDidcomm for the
  // background-vs-offscreen scope rationale.
  const holderDid = await readActiveHolderDid();
  if (!holderDid) return { ok: false, error: "no active VTA connection — connect first" };

  // The page chose this value, and the wallet is about to sign it into a
  // document as the user. Anything that is not a `did:key` is refused here,
  // before the prompt, so the user is never asked to approve a key the RP
  // would reject.
  const sessionKey = req.params.sessionKey;
  if (sessionKey !== undefined && !isDidKey(sessionKey)) {
    return { ok: false, error: "sessionKey must be a did:key (did:key:z…), with no fragment" };
  }

  // M5: pin the rpDid against the requesting origin. First-sight
  // origins seed the pin on approval; subsequent origins asking
  // for a *different* rpDid get a louder consent prompt so the
  // operator can spot a redirect-to-attacker-RP attempt.
  //
  // The base URL is pinned beside the rpDid, because it is where the REST
  // login from this origin went. A changed base URL is treated like a
  // changed rpDid: always prompted, loudly, even for a remembered site.
  const pin: OriginPinStatus = req.origin
    ? await checkOriginPin(req.origin, req.params.rpDid, req.params.baseUrl)
    : { firstSeen: true, rpDidChanged: false, baseUrlChanged: false };

  const consent: Parameters<typeof requestConsent>[0] = {
    origin: req.origin,
    rpDid: req.params.rpDid,
    holderDid,
    ...(sessionKey !== undefined ? { sessionKey } : {}),
  };
  if (pin.rpDidChanged && pin.pinnedRpDid) {
    consent.changedFromRpDid = pin.pinnedRpDid;
  }
  if (pin.baseUrlChanged && pin.pinnedBaseUrl) {
    consent.changedFromBaseUrl = pin.pinnedBaseUrl;
  }
  const approved = await gatedConsent(consent);
  if (!approved) return { ok: false, error: "login denied by user" };

  // This login signs in as the active agent's holder or one of its personas,
  // so the active agent is the one the site's later operations go to.
  const active = await readActiveConnection();
  if (!active.ok) return { ok: false, error: active.error };
  if (req.origin) {
    await pinOrigin(req.origin, req.params.rpDid, active.conn.vtaDid, req.params.baseUrl);
  }

  // Which identity signs in. A per-site persona when this origin has one, the
  // wallet's own when the operator chose it, and otherwise ask — see
  // `resolveLoginIdentity`.
  const identity = await resolveLoginIdentity(req.origin, req.params.rpDid, holderDid, active.conn);
  if (!identity.ok) return { ok: false, error: identity.error };

  // Forward the challenge → authenticate round-trip to offscreen. The holder's
  // signing key only lives unwrapped there (the PRF AES cache is
  // offscreen-module-scoped). Signing from background worked on plaintext
  // wallets but threw `WalletLockedError` on encrypted ones, even when
  // offscreen was unlocked.
  await ensureOffscreenDocument();
  const activeVtaDid = active.conn.vtaDid;
  const conn = active.conn;
  const result = (await chrome.runtime.sendMessage({
    target: OFFSCREEN_TARGET,
    type: OFFSCREEN_REST_LOGIN,
    vtaDid: activeVtaDid,
    params: req.params,
    ...(identity.entryId ? { entryId: identity.entryId } : {}),
    ...(conn?.restBaseUrl ? { restBaseUrl: conn.restBaseUrl } : {}),
  })) as RuntimeLoginResponse;

  if (!result.ok && identity.bound) {
    return {
      ok: false,
      error:
        `${result.error} — this was the first sign-in as ${identity.did}. ` +
        `If ${req.origin ?? "the site"} refused it, that identity needs to be on its access list.`,
    };
  }
  return result;
}

/**
 * Which identity a `login()` at this origin signs in as.
 *
 * Three outcomes, and the third is the one that changed: a per-site persona
 * (minted by the VTA, which holds its key), the wallet's own holder identity,
 * or — when neither has been decided for this origin — a prompt that asks.
 *
 * `login()` used to have no third case. It signed as the holder DID for every
 * site, unconditionally and silently, while the wallet's own explainer told the
 * operator that "each site gets its own identity". Making the persona the
 * default closes that gap; keeping the holder as an *offered* answer is what
 * stops the change breaking every RP ACL that was enrolled before personas
 * existed (see `site-identity.ts`).
 */
async function resolveLoginIdentity(
  origin: string | undefined,
  rpDid: string,
  holderDid: string,
  conn: VaultActive,
): Promise<
  { ok: true; entryId?: string; did: string; bound: boolean } | { ok: false; error: string }
> {
  // No attested origin means no site to bind a persona to. The wallet's own
  // identity is the only honest answer, and it is what this path already did.
  if (!origin) return { ok: true, did: holderDid, bound: false };

  const listed = await handleVaultList({
    type: RUNTIME_VAULT_LIST,
    filter: { secretKind: PROFILE_SECRET_KIND, targetOriginPrefix: origin },
  }, conn);
  if (!listed.ok) return { ok: false, error: listed.error };

  const decision = decideSiteIdentity(
    listed.result.entries,
    origin,
    await prefersHolderIdentity(origin),
  );

  if (decision.kind === "holder") return { ok: true, did: holderDid, bound: false };
  if (decision.kind === "persona") {
    const did = await principalDidFor(origin, decision.entryId, conn);
    if (!did.ok) return { ok: false, error: did.error };
    return { ok: true, entryId: decision.entryId, did: did.did, bound: false };
  }

  // `requestConsent`, not `gatedConsent` — a remembered origin consented to
  // being signed in as an identity already chosen, never to one being chosen
  // for it. Same reasoning as the proxy-login path.
  const chosen = await requestConsent({
    origin,
    rpDid,
    holderDid,
    chooseProfile: true,
    allowHolder: true,
  });
  if (!chosen.approved || !chosen.selectedDid) {
    return { ok: false, error: "login denied by user" };
  }
  if (chosen.remember) await trustOrigin(origin, rpDid);

  if (chosen.selectedDid === HOLDER_IDENTITY) {
    await rememberHolderIdentity(origin);
    return { ok: true, did: holderDid, bound: false };
  }

  const bound = await bindProfileEntry(origin, chosen.selectedDid, rpDid);
  if (!bound.ok) return { ok: false, error: bound.error };
  // A persona now answers for this origin, so a holder record left behind would
  // be a second answer that never wins but is read on every sign-in.
  await forgetSiteIdentity(origin);
  return { ok: true, entryId: bound.entryId, did: chosen.selectedDid, bound: true };
}

/**
 * The identity a session step-up at `origin` is answered as: the persona the
 * origin is bound to (its vault entry), else the wallet's own key.
 *
 * The same `decideSiteIdentity` sign-in uses, so the step-up is signed by the
 * DID the session authenticated as. It never raises the picker: `ask` — no
 * persona and no recorded choice — is the wallet's own key, which is what a
 * sign-in that predates personas used.
 */
async function stepUpIdentity(
  origin: string,
  conn: VaultActive,
): Promise<{ ok: true; entryId?: string } | { ok: false; error: string }> {
  const listed = await handleVaultList({
    type: RUNTIME_VAULT_LIST,
    filter: { secretKind: PROFILE_SECRET_KIND, targetOriginPrefix: origin },
  }, conn);
  if (!listed.ok) return { ok: false, error: listed.error };
  const decision = decideSiteIdentity(
    listed.result.entries,
    origin,
    await prefersHolderIdentity(origin),
  );
  return decision.kind === "persona" ? { ok: true, entryId: decision.entryId } : { ok: true };
}

async function handleLoginDidcomm(
  req: RuntimeLoginDidcommRequest,
): Promise<RuntimeLoginResponse> {
  // Read the holder DID directly from the persisted connection — no
  // decryption needed for a display-only value. Background SW lives
  // in a separate module scope from offscreen and has no PRF AES
  // cache, so calling `loadActiveHolder` here would throw
  // `WalletLockedError` on an encrypted wallet even when offscreen
  // is unlocked.
  const holderDid = await readActiveHolderDid();
  if (!holderDid) return { ok: false, error: "no active VTA connection — connect first" };

  // M5: origin → controlDid pinning (analogous to the SIOP
  // login path; the DIDComm rpDid here is the RP's controlDid).
  const pin = req.origin
    ? await checkOriginPin(req.origin, req.params.controlDid)
    : { firstSeen: true, rpDidChanged: false, baseUrlChanged: false, pinnedRpDid: undefined };

  const consent: Parameters<typeof requestConsent>[0] = {
    origin: req.origin,
    rpDid: req.params.controlDid,
    holderDid,
  };
  if (pin.rpDidChanged && pin.pinnedRpDid) {
    consent.changedFromRpDid = pin.pinnedRpDid;
  }
  const approved = await gatedConsent(consent);
  if (!approved) return { ok: false, error: "login denied by user" };

  // Signs in as the active agent's identity, so the site's later operations
  // go to the active agent (see `handleLogin`).
  const active = await readActiveConnection();
  if (!active.ok) return { ok: false, error: active.error };
  if (req.origin) {
    await pinOrigin(req.origin, req.params.controlDid, active.conn.vtaDid);
  }

  // Same question as the REST path, same answer: a per-site persona signs the
  // auth documents when this origin has one. The transport stays the wallet's
  // own — the RP reads the caller off the document's proof, not off who
  // delivered it.
  const identity = await resolveLoginIdentity(req.origin, req.params.controlDid, holderDid, active.conn);
  if (!identity.ok) return { ok: false, error: identity.error };

  await ensureOffscreenDocument();
  const offscreenRequest: OffscreenDidcommLoginRequest = {
    target: OFFSCREEN_TARGET,
    type: OFFSCREEN_DIDCOMM_LOGIN,
    vtaDid: active.conn.vtaDid,
    params: req.params,
    ...(identity.entryId ? { entryId: identity.entryId } : {}),
    ...(active.conn.restBaseUrl ? { restBaseUrl: active.conn.restBaseUrl } : {}),
  };
  const result = (await chrome.runtime.sendMessage(offscreenRequest)) as RuntimeLoginResponse;

  if (!result.ok && identity.bound) {
    return {
      ok: false,
      error:
        `${result.error} — this was the first sign-in as ${identity.did}. ` +
        `If ${req.origin ?? "the site"} refused it, that identity needs to be on its access list.`,
    };
  }
  return result;
}

async function handleApproveSessionStepUp(
  req: RuntimeApproveSessionStepUpRequest,
): Promise<RuntimeApproveSessionStepUpResponse> {
  // NO consent prompt here. The step-up prompt fires mid-flow instead: the
  // offscreen verifies the approve-request the page handed in (proof +
  // enrolled-executor signer + issuer == rpDid + addressed to and naming this
  // holder), and only then asks back via RUNTIME_STEP_UP_CONSENT — so the
  // prompt can show the human the VERIFIED `reason` from inside the
  // signature (the spec's rule is verify-BEFORE-surfacing). Nothing is signed
  // unless that prompt approves.
  //
  // The page opened the step-up with its own session key and sends the
  // decision itself; the wallet is given no session token and contacts no
  // one. The signer is the identity the base login used, at the agent it
  // signed in through — never one the page names.
  //
  // Refused before anything is verified or prompted: the page may only have a
  // step-up approved for the RP DID its origin is pinned to by an approved
  // login. See `pageStepUpBindingRefusal`.
  const pin = await readOriginPin(req.origin);
  const bindingRefusal = pageStepUpBindingRefusal(req.origin, pin, req.params?.rpDid);
  if (bindingRefusal) return { ok: false, error: bindingRefusal };
  // The agent the site signed in through, not whichever is active: the
  // session's subject is an identity that agent holds, and no other agent can
  // answer as it.
  const active = await siteConnection(req.origin);
  if (!active.ok) return { ok: false, error: active.error };
  // The session's subject is whoever signed in: the persona this origin is
  // bound to, when it has one. The step-up must be answered by that same
  // identity, so it is decided the way sign-in decides it — without a
  // picker, which belongs to sign-in alone.
  const identity = await stepUpIdentity(req.origin, active.conn);
  if (!identity.ok) return { ok: false, error: identity.error };
  await ensureOffscreenDocument();
  const offscreenRequest: OffscreenApproveSessionStepUpRequest = {
    target: OFFSCREEN_TARGET,
    type: OFFSCREEN_APPROVE_SESSION_STEP_UP,
    vtaDid: active.conn.vtaDid,
    params: req.params,
    origin: req.origin,
    // The sign-in that pinned this origin is what enrolls its RP as the
    // step-up's executor; the binding check above has just matched it.
    ...(pin ? { signedInRpDid: pin.rpDid } : {}),
    ...(identity.entryId ? { entryId: identity.entryId } : {}),
    ...(active.conn.restBaseUrl ? { restBaseUrl: active.conn.restBaseUrl } : {}),
  };
  return (await chrome.runtime.sendMessage(
    offscreenRequest,
  )) as RuntimeApproveSessionStepUpResponse;
}

/** Longest RP-authored reason the consent prompt will carry. Anything past
 *  this is truncated with an ellipsis — the prompt is a decision surface, not
 *  a document viewer, and an unbounded string in a query param is asking for
 *  trouble. */
const MAX_STEP_UP_REASON_CHARS = 500;

/**
 * The offscreen's mid-flow step-up consent ask (RUNTIME_STEP_UP_CONSENT).
 * Reached only after the approve-request verified, so the `reason` shown here
 * is attributable to the proven issuer. Still routed through `gatedConsent`:
 * an origin the user ticked "remember this site" for keeps skipping the
 * prompt, exactly as the pre-#103 step-up prompt did — the reorder changes
 * *when* the prompt fires and *what it shows*, not who sees one.
 */
async function handleStepUpConsent(
  req: RuntimeStepUpConsentRequest,
): Promise<RuntimeStepUpConsentResponse> {
  // Untrusted-but-attributed prose: cap the length and strip control
  // characters (bidi overrides, escapes) that could visually reorder or hide
  // parts of what the human reads. React already renders it as plain text —
  // this guards the *legibility* of the string, not just its inertness.
  const cleaned = req.reason
    ?.replace(
      // eslint-disable-next-line no-control-regex -- stripping controls is the point
      /[\u0000-\u0008\u000B-\u001F\u007F\u200E\u200F\u202A-\u202E\u2066-\u2069]/g,
      "",
    )
    .trim();
  const reason =
    cleaned && cleaned.length > MAX_STEP_UP_REASON_CHARS
      ? `${cleaned.slice(0, MAX_STEP_UP_REASON_CHARS)}…`
      : cleaned;
  // Re-checked here as well as before the flow started: the pin is read again
  // for the prompt, and a pin that changed underneath the flow is a denial,
  // never a prompt for a pairing the human has not confirmed.
  const pin = await readOriginPin(req.origin);
  if (pageStepUpBindingRefusal(req.origin, pin, req.rpDid)) {
    return { approved: false };
  }
  const approved = await gatedConsent({
    origin: req.origin,
    rpDid: req.rpDid,
    holderDid: req.holderDid,
    stepUp: true,
    pinned: { ...(pin?.baseUrl ? { baseUrl: pin.baseUrl } : {}) },
    ...(reason ? { reason } : {}),
  });
  return { approved };
}

// Page-facing authenticated fetches must never hang the requesting page against
// a blackholed / wedged VTA: bound every one with an abort timeout (R1.2). A
// stalled VTA then surfaces as a clean `{ ok: false, error }` (via the message
// dispatcher's `.catch`) instead of an `await` that never resolves — which also
// pins the MV3 worker awake and stacks further requests behind it.
const PROXY_FETCH_TIMEOUT_MS = 20_000;

/** Thrown when an egress point needs a host grant the user hasn't made.
 *  Carries the origin so the UI can name it in the prompt, and a stable
 *  `code` so callers match on it rather than on the message (R3.7). */
export class HostPermissionError extends Error {
  readonly code = HOST_PERMISSION_REQUIRED;
  constructor(readonly origin: string) {
    super(
      `access to ${displayHostFor(origin)} has not been granted — ` +
        `approve it in the wallet popup and retry`,
    );
    this.name = "HostPermissionError";
  }
}

/** Refuse a page's proxied fetch to anywhere but its own origin or its pinned
 *  relying party (`proxyTargetRefusal`). `origin` is the browser-attested one. */
async function assertProxyTarget(origin: string, url: string): Promise<void> {
  const refusal = proxyTargetRefusal(origin, url, (await readOriginPin(origin))?.baseUrl);
  if (refusal) throw new PageRefusal(refusal, "originNotPermitted");
}

async function proxyFetch(url: string, init: RequestInit): Promise<Response> {
  // Judged before the grant is checked — see `proxy-url.ts` for what that
  // covers and why it runs first.
  vetEgressUrl(url);
  // Host grants are per-origin and requested just-in-time from a UI context
  // (host-permissions.ts). A service worker cannot prompt, so an ungranted
  // origin fails fast with a code the popup knows how to act on — rather
  // than as an opaque CORS failure 20 seconds later.
  if (!(await hasOriginPermission(url))) {
    throw new HostPermissionError(url);
  }
  try {
    return await fetch(url, {
      ...init,
      // A grant is per-origin, and a redirect leaves that origin. A 302 to
      // `http://localhost:…` or `http://169.254.169.254/…` would be followed
      // with the extension's permissions and come back through the bridge as
      // though the granted origin had answered it. There is no re-vetting
      // available in a browser — `redirect: "manual"` yields an opaque
      // response nothing can inspect — so the redirect is refused instead.
      // After `...init` deliberately: a caller cannot spread this away.
      redirect: "error",
      signal: AbortSignal.timeout(PROXY_FETCH_TIMEOUT_MS),
    });
  } catch (e) {
    if (e instanceof DOMException && e.name === "TimeoutError") {
      throw new Error(
        `request to ${url} timed out after ${PROXY_FETCH_TIMEOUT_MS / 1000}s ` +
          `(VTA unreachable or not responding)`,
      );
    }
    throw e;
  }
}

// An authenticated GET the wallet runs on a page's behalf. The service
// worker has host permissions, so this isn't subject to the page's
// cross-origin CORS restriction. Read-only, so no consent prompt.
async function handleApiGet(req: RuntimeApiGetRequest): Promise<RuntimeApiGetResponse> {
  const base = req.params.baseUrl.replace(/\/+$/, "");
  await assertProxyTarget(req.origin, base + req.params.path);
  const res = await proxyFetch(base + req.params.path, {
    headers: { authorization: `Bearer ${req.params.accessToken}` },
  });
  const text = await res.text();
  let body: unknown;
  try {
    body = JSON.parse(text);
  } catch {
    body = text;
  }
  return { ok: true, result: { status: res.status, body } };
}

// Query the offscreen doc for its warm mediator-session status (for the
// demo's connection indicator). Brings the offscreen up if it isn't running
// so the very first poll reflects real state.
async function handleMediatorStatus(): Promise<RuntimeMediatorStatusResponse> {
  await ensureOffscreenDocument();
  const result = (await chrome.runtime.sendMessage({
    target: OFFSCREEN_TARGET,
    type: OFFSCREEN_GET_STATUS,
  })) as { mediators: { mediatorDid: string; state: MediatorConnectionState }[] };
  // Rebuilt rather than passed through: the offscreen snapshot names each
  // mediator, and a page is told only how many sessions are in which state.
  const out: MediatorStatusResult = {
    mediators: result.mediators.map(({ state }) => ({ state })),
  };
  return { ok: true, result: out };
}

// What the last session build observed per transport, for the wallet's own UI
// (Setup / Network panes). Unlike `handleMediatorStatus` this is not page
// facing — see the note on `RUNTIME_TRANSPORT_HEALTH`.
//
// Does NOT bring the offscreen document up. An observation only exists
// because a session was built, so starting the document to ask would always
// answer "nothing observed" while making the wallet do work; a wallet that
// has done nothing yet should simply say so.
async function handleTransportHealth(): Promise<RuntimeTransportHealthResponse> {
  try {
    const res = (await chrome.runtime.sendMessage({
      target: OFFSCREEN_TARGET,
      type: OFFSCREEN_TRANSPORT_HEALTH,
    })) as RuntimeTransportHealthResponse | undefined;
    return res ?? { ok: true, result: { byVta: {}, sessions: [] } };
  } catch {
    // No offscreen document listening yet — nothing has been observed.
    return { ok: true, result: { byVta: {}, sessions: [] } };
  }
}

// The connection self-test. Unlike `handleTransportHealth` this DOES bring the
// offscreen document up: the user asked for the checks to run, and running
// them is the point — there is no useful answer to give from the worker, which
// has neither the DID resolver nor the wallet's origin-governed fetch.
async function handleRunDiagnostics(
  req: RuntimeRunDiagnosticsRequest,
): Promise<RuntimeRunDiagnosticsResponse> {
  await ensureOffscreenDocument();
  return (await chrome.runtime.sendMessage({
    target: OFFSCREEN_TARGET,
    type: OFFSCREEN_RUN_DIAGNOSTICS,
    vtaDid: req.vtaDid,
  })) as RuntimeRunDiagnosticsResponse;
}

// Onboarding (popup-driven): both phases run in the offscreen doc (DID
// resolution + the mediator session need import()/DOM). The background just
// brings the offscreen up and relays.
async function handleOnboardPrepare(
  req: RuntimeOnboardPrepareRequest,
): Promise<RuntimeOnboardPrepareResponse> {
  await ensureOffscreenDocument();
  return (await chrome.runtime.sendMessage({
    target: OFFSCREEN_TARGET,
    type: OFFSCREEN_ONBOARD_PREPARE,
    vtaDid: req.vtaDid,
    adminScope: req.adminScope,
    ...(req.context ? { context: req.context } : {}),
    ...(req.personaHolder ? { personaHolder: true } : {}),
  })) as RuntimeOnboardPrepareResponse;
}

/** Relay the onboarding context listing. Speaks as the pending ephemeral, so
 *  it is only answerable between `prepare` and `connect` — the offscreen
 *  handler says so rather than inventing an empty list. */
async function handleOnboardContexts(): Promise<RuntimeOnboardContextsResponse> {
  await ensureOffscreenDocument();
  return (await chrome.runtime.sendMessage({
    target: OFFSCREEN_TARGET,
    type: OFFSCREEN_ONBOARD_CONTEXTS,
  })) as RuntimeOnboardContextsResponse;
}

async function handleOnboardConnect(
  req: RuntimeOnboardConnectRequest,
): Promise<RuntimeOnboardConnectResponse> {
  await ensureOffscreenDocument();
  return (await chrome.runtime.sendMessage({
    target: OFFSCREEN_TARGET,
    type: OFFSCREEN_ONBOARD_CONNECT,
    // `context` and `adminScope` are required and always forwarded: the
    // wallet names where it lives and how far it reaches, and a hop that
    // dropped either would have the offscreen document decide for it.
    context: req.context,
    adminScope: req.adminScope,
    ...(req.createIfMissing ? { createIfMissing: true } : {}),
    ...(req.mediatorDid ? { mediatorDid: req.mediatorDid } : {}),
  })) as RuntimeOnboardConnectResponse;
}

async function handleHolderState(): Promise<RuntimeHolderStateResponse> {
  await ensureOffscreenDocument();
  return (await chrome.runtime.sendMessage({
    target: OFFSCREEN_TARGET,
    type: OFFSCREEN_HOLDER_STATE,
  })) as RuntimeHolderStateResponse;
}

async function handleUnlockPrf(
  req: RuntimeUnlockPrfRequest,
): Promise<RuntimeUnlockPrfResponse> {
  await ensureOffscreenDocument();
  const res = (await chrome.runtime.sendMessage({
    target: OFFSCREEN_TARGET,
    type: OFFSCREEN_UNLOCK_PRF,
    prfOutputB64u: req.prfOutputB64u,
  })) as RuntimeUnlockPrfResponse;
  // Re-arm any inbound listeners that failed during the locked-state
  // startup path. `startInbound`'s loadHolder call throws
  // WalletLockedError when the cache is empty; the catch just logs
  // and moves on, leaving the listener missing. Now that the cache is
  // warm we can retry — `startInboundListener` reconciles, opening
  // missing sessions without touching existing ones.
  if (res.ok) {
    void startInboundListener();
    // RP pages that hit `WalletLockedError` on an earlier request can
    // now retry — broadcast so they know the gap is over without
    // having to refresh the page.
    void broadcastWalletEvent("unlocked");
  }
  return res;
}

async function handleUnlockApprover(
  req: RuntimeUnlockApproverRequest,
): Promise<RuntimeUnlockApproverResponse> {
  await ensureOffscreenDocument();
  return (await chrome.runtime.sendMessage({
    target: OFFSCREEN_TARGET,
    type: OFFSCREEN_UNLOCK_APPROVER,
    prfOutputB64u: req.prfOutputB64u,
    vtaDid: req.vtaDid,
  })) as RuntimeUnlockApproverResponse;
}

async function handleWalletLockState(
  req: RuntimeWalletLockStateRequest,
): Promise<RuntimeWalletLockStateResponse> {
  await ensureOffscreenDocument();
  return (await chrome.runtime.sendMessage({
    target: OFFSCREEN_TARGET,
    type: OFFSCREEN_WALLET_LOCK_STATE,
    ...(req.vtaDid ? { vtaDid: req.vtaDid } : {}),
  })) as RuntimeWalletLockStateResponse;
}

/**
 * Follow each agent that has moved its relay.
 *
 * Distinct from the adopt-when-blank pass in `startInboundListener`, and for a
 * reason that only shows up when you ask how inbound actually arrives: **a v4
 * holder is a `did:key`, which carries no service endpoint, and the wallet
 * publishes its inbox to nobody.** There is no discovery path. So an executor
 * pushing to this wallet can only hand the message to a mediator it already
 * knows — its own — and the wallet hears it only if it is listening there. An
 * inbox is not an address the wallet owns; it is "wherever that agent's relay
 * is", and an agent pinned to yesterday's mediator goes dark while every check
 * still reports green.
 *
 * So an `agent`-sourced inbox FOLLOWS its agent's DID document. An
 * `operator`-sourced one never moves: someone running more than one relay
 * chose it, and that override is the whole reason provenance exists.
 *
 * Run on browser startup and on update, not per worker spin-up. MV3 respawns
 * the worker on almost any event, and a DID-document fetch per agent on each
 * would be a lot of network for a value that changes when someone redeploys a
 * mediator. The adopt-when-blank pass still runs every spin-up — it reads the
 * persisted connection and costs nothing.
 */
async function followAgentInbox(): Promise<void> {
  const vtaDids = await readAllVtaDids();
  if (vtaDids.length === 0) return;
  const settings = await getSettings();
  let moved = false;

  for (const vtaDid of vtaDids) {
    const held = inboxFor(settings, vtaDid);
    if (held?.source === "operator") continue; // pinned, deliberately

    let live: string | undefined;
    try {
      const resp = await handleRefreshVtaTransports({
        type: RUNTIME_REFRESH_VTA_TRANSPORTS,
        vtaDid,
      });
      if (!resp.ok) throw new Error(resp.error);
      // The relay it pushes through: DIDComm's, else TSP's (the inbox session
      // carries both) — `agentRelayMediator`'s rule, on the refresh shape.
      live = resp.result.mediatorDid ?? resp.result.tspMediatorDid;
    } catch (e) {
      // A DID document we could not read says nothing about where the relay
      // is, so it must not be read as "it moved to nowhere". Keep what we have
      // — and keep going: one unreachable agent must not stop the others being
      // checked.
      console.warn("[pnm inbound] could not re-resolve the relay for", vtaDid, e);
      continue;
    }

    if (!live) {
      console.warn(
        "[pnm inbound]",
        vtaDid,
        "advertises no relay (DIDComm or TSP) — nothing can be pushed to this wallet through it.",
      );
      continue;
    }
    if (live === held?.did) continue;

    await setInbox(vtaDid, { did: live, source: "agent" });
    moved = true;
    console.info("[pnm inbound]", vtaDid, "moved its relay:", held?.did ?? "(none)", "→", live);
  }

  // One reconcile after the sweep, not one per agent: each call re-reads the
  // whole map and reopens what is missing, so doing it inside the loop would
  // repeat that work for every agent that moved.
  if (moved) await startInboundListener();
}

async function handleRefreshVtaTransports(
  req: RuntimeRefreshVtaTransportsRequest,
): Promise<RuntimeRefreshVtaTransportsResponse> {
  await ensureOffscreenDocument();
  return (await chrome.runtime.sendMessage({
    target: OFFSCREEN_TARGET,
    type: OFFSCREEN_REFRESH_VTA_TRANSPORTS,
    vtaDid: req.vtaDid,
  })) as RuntimeRefreshVtaTransportsResponse;
}

async function handleForgetHolderRecord(
  req: RuntimeForgetHolderRecordRequest,
): Promise<RuntimeForgetHolderRecordResponse> {
  await ensureOffscreenDocument();
  return (await chrome.runtime.sendMessage({
    target: OFFSCREEN_TARGET,
    type: OFFSCREEN_FORGET_HOLDER_RECORD,
    vtaDid: req.vtaDid,
  })) as RuntimeForgetHolderRecordResponse;
}

async function handleListContexts(): Promise<RuntimeListContextsResponse> {
  const active = await readActiveConnection();
  if (!active.ok) return { ok: false, error: active.error };
  await ensureOffscreenDocument();
  return (await chrome.runtime.sendMessage({
    target: OFFSCREEN_TARGET,
    type: OFFSCREEN_LIST_CONTEXTS,
    vtaDid: active.conn.vtaDid,
    restBaseUrl: active.conn.restBaseUrl,
  })) as RuntimeListContextsResponse;
}

async function handleListDids(req: RuntimeListDidsRequest): Promise<RuntimeListDidsResponse> {
  const active = await readActiveConnection();
  if (!active.ok) return { ok: false, error: active.error };
  await ensureOffscreenDocument();
  return (await chrome.runtime.sendMessage({
    target: OFFSCREEN_TARGET,
    type: OFFSCREEN_LIST_DIDS,
    vtaDid: active.conn.vtaDid,
    restBaseUrl: active.conn.restBaseUrl,
    ...(req.contextId ? { contextId: req.contextId } : {}),
  })) as RuntimeListDidsResponse;
}

async function handleCreateContext(
  req: RuntimeCreateContextRequest,
): Promise<RuntimeCreateContextResponse> {
  const active = await readActiveConnection();
  if (!active.ok) return { ok: false, error: active.error };
  await ensureOffscreenDocument();
  return (await chrome.runtime.sendMessage({
    target: OFFSCREEN_TARGET,
    type: OFFSCREEN_CREATE_CONTEXT,
    vtaDid: active.conn.vtaDid,
    restBaseUrl: active.conn.restBaseUrl,
    id: req.id,
    ...(req.name ? { name: req.name } : {}),
    ...(req.description ? { description: req.description } : {}),
  })) as RuntimeCreateContextResponse;
}

async function handleDeriveSigningKeyId(
  req: RuntimeDeriveSigningKeyIdRequest,
): Promise<RuntimeDeriveSigningKeyIdResponse> {
  // No active-connection check — derivation runs purely on the DID
  // string + the wallet's DID resolver (network for did:webvh, local
  // for did:key / did:peer). The popup can call this even before
  // onboarding completes.
  await ensureOffscreenDocument();
  return (await chrome.runtime.sendMessage({
    target: OFFSCREEN_TARGET,
    type: OFFSCREEN_DERIVE_SIGNING_KEY_ID,
    did: req.did,
  })) as RuntimeDeriveSigningKeyIdResponse;
}

/**
 * The generic page → VTA task relay.
 *
 * The page proposes a type URI and a payload. That is all it proposes: the
 * envelope is minted in the offscreen, inside the device's trust boundary, and
 * stamped with the browser-attested origin. The wallet never counter-signs a
 * document the page wrote.
 *
 * ## Why this prompts every time, and offers no "remember"
 *
 * `gatedConsent` would be the obvious choice, and it is the wrong one. It
 * short-circuits on origin trust — and origin trust is not capability trust.
 *
 * Under a per-method surface, a "remember this site" tick meant "this site may
 * call `vaultList()` and `proxyLogin()`", because those were the only things it
 * could call. Under a *generic* relay it would mean "this site may ask my agent
 * to do anything at all", and a tick made once on a `vaultList()` prompt would
 * silently authorize a DID deactivation a year later. The set of things the
 * grant covers grew, without the user ever being asked about the new members.
 *
 * The VTA's policy engine is the real authority here, and when its `requireConsent`
 * fires, the approver gets a properly informed prompt showing what the task will
 * actually do. But `config.policy.enforcement` is **opt-in and defaults to off** —
 * so on a default deployment this prompt is the only thing standing between an
 * arbitrary page and an arbitrary task. It does not get to be skippable.
 *
 * The right long-term answer is scoped grants — `(origin, subject, typeGlob,
 * expiry)`, rememberable only for tasks the VTA classifies `sideEffects: none`.
 * Until those exist, ask.
 */
/** `https://trusttasks.org/spec/vta/webvh/dids/update/1.1` → `vta/webvh/dids/update`.
 *  A readable short label for prompt copy; falls back to the full URI. */
function taskLabel(typeUri: string): string {
  const m = /\/spec\/(.+)\/[\d.]+$/.exec(typeUri);
  return m?.[1] ?? typeUri;
}

async function handleRequestTask(
  req: RuntimeRequestTaskRequest,
): Promise<RuntimeRequestTaskResponse> {
  // The agent this site signed in through (`siteConnection`).
  const active = await siteConnection(req.origin);
  if (!active.ok) return { ok: false, error: active.error };

  // Worker-mode gate: the user consents to their agent *sending this request to
  // the VTA*, not to the change itself — that is the approver's job, on a
  // visibly different surface. The copy says "send … to your VTA" so it can't be
  // mistaken for the approval step, and the WORKER banner on the confirm popup
  // reinforces it. Kept un-skippable on purpose: with policy enforcement off this
  // is the only thing between an arbitrary page and an arbitrary task.
  //
  // The one exemption is the replay that *completes* a consent ceremony: same
  // origin, same params, already refused once with `consentRequired`, and a
  // matching grant since relayed. The human approved that exact payload here and
  // then again on the approving device — see `consent-replay.ts` for why asking
  // a third time costs more than it buys.
  // Refused before anything else, including before the consent prompt: the
  // prompt is what makes this reachable, not what makes it safe. See
  // `page-task-policy.ts` for why the persona family is not a page's to drive.
  const refusal = pageTaskRefusal(req.params.type);
  if (refusal !== null) return { ok: false, error: refusal };

  const key = replayKey(req.origin, req.params);
  if (!consentReplays.consumeIfArmed(key)) {
    const approved = await requestConsent({
      origin: req.origin,
      action: `send a "${taskLabel(req.params.type)}" request to your VTA`,
      noRemember: true,
    });
    if (!approved.approved) return { ok: false, error: "user denied the request" };
  }

  await ensureOffscreenDocument();
  const res = (await chrome.runtime.sendMessage({
    target: OFFSCREEN_TARGET,
    type: OFFSCREEN_REQUEST_TASK,
    vtaDid: active.conn.vtaDid,
    restBaseUrl: active.conn.restBaseUrl,
    origin: req.origin,
    params: req.params,
  })) as OffscreenRequestTaskResponse;

  // A consent refusal is the only thing that arms a replay, and it carries the
  // VTA's own salted digest — the same value its `task-consent/granted` notice
  // will quote. Taking it from the wire rather than recomputing it is what keeps
  // a second implementation of that hash from existing here to drift.
  if (res.ok && res.result?.kind === "consentRequired") {
    const digest = res.result.payloadDigest;
    if (typeof digest === "string" && digest) consentReplays.recordConsentRequired(key, digest);
  }
  // Rebuilt, not returned. The offscreen document answers the console and the
  // page from the same branch, and its failure now carries the agent's own
  // `code` and `details`. A page gets neither: it proposed a task and is
  // entitled to know it was refused, not to read the agent's internal account
  // of why — a details object naming other personas, other contexts or an ACL's
  // contents is a disclosure, and it would arrive at any site that called
  // `requestTask` and caught the error.
  //
  // Written as an explicit reconstruction rather than a cast, because a cast is
  // how the extra members would travel anyway: `as RuntimeRequestTaskResponse`
  // narrows the *type* and copies the object whole.
  if (res.ok) return res;
  return { ok: false, error: res.error };
}

/**
 * True when this message came from one of the extension's own pages.
 *
 * `sender.id === chrome.runtime.id` — already checked for every message — does
 * NOT answer this: a content script is our script, injected into someone else's
 * page, and passes it. `sender.url` is set by the browser from the context the
 * message actually left, so an extension page reads
 * `chrome-extension://<id>/manager.html` while a content script reads the page
 * it is running in. That is the whole distinction, and it is not forgeable from
 * page content.
 *
 * Used to gate the management console's relay, which — unlike the page-facing
 * one — does not stop to ask a human before each task.
 */
function isExtensionPageSender(sender: chrome.runtime.MessageSender): boolean {
  const base = chrome.runtime.getURL("");
  return typeof sender.url === "string" && sender.url.startsWith(base);
}

function internalSenderRefusal(
  type: string | undefined,
  sender: chrome.runtime.MessageSender,
): string | null {
  return senderRefusal(type, sender, {
    extensionBase: chrome.runtime.getURL(""),
    pageFacing: PAGE_FACING_TYPES,
  });
}

/**
 * Run one administration task proposed by the management console.
 *
 * ## Why this does not prompt, when `handleRequestTask` always does
 *
 * That prompt exists because an arbitrary web page is proposing an arbitrary
 * task, and under a generic relay a remembered grant would mean "this site may
 * ask my agent to do anything at all". Neither half is true here: the caller is
 * an extension page the operator opened themselves, and there is no origin to
 * remember or to be wrong about. Prompting per call would also make the surface
 * unusable — a console reads a dozen lists to draw one screen, and a human who
 * clicks through twelve identical dialogs to see a page is not consenting to
 * anything, they are dismissing an obstacle.
 *
 * What still stands between the console and a destructive change: the agent's
 * own policy engine, which answers `requireConsent` as a `consentRequired`
 * outcome that the console renders as an approval ceremony rather than an
 * error; the agent's ACL, which is the only authority that decides whether this
 * caller may act at all; and the console's own preview-then-confirm on every
 * irreversible action, which shows the agent's account of what would be
 * destroyed rather than a generic "are you sure".
 *
 * The origin stamped into the task is this extension's own. That is the honest
 * answer — the console really is the caller — and it is what the agent's audit
 * trail will record.
 */
async function handleManagerTask(
  req: RuntimeManagerTaskRequest,
): Promise<RuntimeManagerTaskResponse> {
  const active = await readActiveConnection();
  if (!active.ok) return { ok: false, error: active.error };

  await ensureOffscreenDocument();
  // No `origin`. There is no proposing page — the operator is acting directly,
  // the same position a CLI is in — and `requestTask` is explicit that a caller
  // with no attested origin should omit it rather than invent one. Inventing
  // this extension's own put an `ext` member on every payload, which some agent
  // payload structs reject outright.
  //
  // Passed through whole, failure members and all. The console is the
  // operator's own program and a refusal's `code`/`details` are exactly what it
  // needs to render one (R3.7) — see `RelayTaskFailure` in `bridge-protocol.ts`.
  // The page path takes the opposite decision a few functions down.
  return (await chrome.runtime.sendMessage({
    target: OFFSCREEN_TARGET,
    type: OFFSCREEN_REQUEST_TASK,
    vtaDid: active.conn.vtaDid,
    restBaseUrl: active.conn.restBaseUrl,
    params: req.params,
  })) as OffscreenRequestTaskResponse;
}

/**
 * Before a room-file transfer: the host's endpoint (from its DID document,
 * resolved in the offscreen document), whether the wallet may reach it, and the
 * agent that acts. Leaves the offscreen document running for the port the
 * console opens next.
 *
 * The permission is only *checked* here — a worker cannot ask for one. The
 * console asks, in the click, for the origin this returns.
 */
async function handleRoomFilesPrepare(
  req: RuntimeRoomFilesPrepareRequest,
): Promise<RuntimeRoomFilesPrepareResponse> {
  const active = await readActiveConnection();
  if (!active.ok) return { ok: false, error: active.error };
  await ensureOffscreenDocument();
  const resolved = (await chrome.runtime.sendMessage({
    target: OFFSCREEN_TARGET,
    type: OFFSCREEN_ROOM_HOST_ENDPOINT,
    hostDid: req.hostDid,
  })) as OffscreenRoomHostEndpointResponse;
  if (!resolved.ok) return { ok: false, error: resolved.error, ...(resolved.code ? { code: resolved.code } : {}) };
  return {
    ok: true,
    result: {
      endpoint: resolved.endpoint,
      granted: await hasOriginPermission(resolved.endpoint),
      vtaDid: active.conn.vtaDid,
      ...(active.conn.restBaseUrl ? { restBaseUrl: active.conn.restBaseUrl } : {}),
    },
  };
}

// Sign a Trust-Task envelope with the wallet's holder did:peer #key-2.
// Forward to the offscreen which loads the holder identity + calls the core
// `signTrustTask` helper.
//
// This is the most powerful method on the page-facing surface: it signs an
// *arbitrary* envelope with the holder key. It used to prompt for nothing and
// ignore the origin it was handed, on the reasoning that per-signature prompts
// would be crippling for normal RP usage (every ACL operation, etc.).
//
// The ergonomic point stands, but "don't prompt a site the user has connected"
// is not the same as "don't prompt anyone" — and as written, *any* page could
// ask for a signature over anything, which under a generic task relay is a
// straight bypass of the VTA's policy engine: why go through a gate that can
// require consent when you can ask the wallet to sign whatever you like?
//
// So: gate on the origin, which is now the browser-attested one. A site the user
// has already connected short-circuits inside `gatedConsent` and sees no prompt,
// preserving the ergonomics. Any other origin is asked, and is told which task
// type it is being asked to sign.
async function handleSignTrustTask(
  req: RuntimeSignTrustTaskRequest,
): Promise<RuntimeSignTrustTaskResponse> {
  // The agent this site signed in through: a signature as the identity the
  // site knows can only come from the agent that holds it.
  const active = await siteConnection(req.origin);
  if (!active.ok) return { ok: false, error: active.error };
  if (isApproverSignedResponse(req.params.envelope)) {
    return handleSignApproverResponse(req, active.conn.vtaDid, active.conn.restBaseUrl);
  }
  if (isApproverSignedDecision(req.params.envelope)) {
    return handleSignApproverDecision(req, active.conn.vtaDid, active.conn.restBaseUrl);
  }
  // Refused before any prompt: shapes no answer to the prompt could make safe
  // (unaddressed, addressed to the holder's own agent, an approval, a family a
  // page may not drive). See `pageSignRefusal`.
  const refusal = pageSignRefusal(req.params.envelope, active.conn.vtaDid);
  if (refusal) return { ok: false, error: refusal };
  const { type: label, recipient } = req.params.envelope as { type: string; recipient: string };
  // And only for the relying party this origin is pinned to by a login the
  // human approved: a signature addressed to any other party is refused, as is
  // any signature for an origin with no pin. Nothing here pins. See
  // `pageSignBindingRefusal`.
  const bindingRefusal = pageSignBindingRefusal(
    req.origin,
    await readOriginPin(req.origin),
    recipient,
  );
  if (bindingRefusal) return { ok: false, error: bindingRefusal };
  // A key authorization signed as an identity is the member enrolling a key
  // that then acts as them at that community: the agent signs it only with
  // this device's UV decision, so it is approved in the sign-in window, not on
  // the plain signing prompt.
  if (req.params.asDid && isKeyAuthorizationType(label)) {
    return handleSignKeyAuthorization(req.origin, req.params.asDid, req.params.envelope as Record<string, unknown>);
  }
  // `requestConsent`, NOT `gatedConsent`.
  //
  // `gatedConsent` short-circuits for a remembered origin and prompts for
  // nothing — which is fine for a login, whose "remember this site" grant means
  // "let this site log me in". It is not fine here. This method signs an
  // *arbitrary* envelope with the holder key, so a remember-grant that silenced
  // it would mean "let this site sign anything, forever" — a tick made once on a
  // login prompt authorizing a DID deactivation a year later.
  //
  // Origin trust is not capability trust. There is no envelope worth signing
  // unprompted, so this always asks, and offers no "remember".
  //
  // The recipient is shown as the relying party: the signature is the holder's
  // request to that party, and to no other — and the prompt says it is the
  // party this origin is pinned to.
  const approved = await requestConsent({
    origin: req.origin,
    rpDid: recipient,
    pinned: {},
    ...(req.params.asDid ? { holderDid: req.params.asDid } : {}),
    action: `Sign ${label}`,
    noRemember: true,
    // The whole envelope, every member: the type alone let a page have any
    // payload signed under a prompt that never showed it. A one-time code is
    // the exception: it is named and hidden.
    document: renderSignDocument(req.params.envelope as Record<string, unknown>),
  });
  if (!approved.approved) return { ok: false, error: "user denied signing" };

  await ensureOffscreenDocument();
  // Always include the active connection's restBaseUrl — the offscreen
  // only uses it on the `asDid` branch (which needs to call
  // `vault/sign-trust-task/0.1` against the VTA). On the holder-signed
  // path the restBaseUrl is harmless overhead.
  return (await chrome.runtime.sendMessage({
    target: OFFSCREEN_TARGET,
    type: OFFSCREEN_SIGN_TRUST_TASK,
    vtaDid: active.conn.vtaDid,
    restBaseUrl: active.conn.restBaseUrl,
    params: req.params,
  })) as RuntimeSignTrustTaskResponse;
}

// ── Step-up approver (`auth/step-up/approver/attest/0.1`) ──────────────────
//
// Four page-facing methods over the wallet's per-audience approver
// (`@openvtc/pnm-core`'s `store/step-up-approver.ts`). Every one is held to the
// relying party the origin is pinned to (`pageApproverAudienceRefusal`), and
// every signature waits on the approver prompt's biometric, whose PRF output is
// the only thing that unwraps the key. The offscreen document holds the store
// and re-runs every check beside the key; the background's checks only decide
// whether a human is shown anything at all.

/** Issued statements, by id, for the one approve-response each may ride in. */
const ISSUED_STATEMENT_PREFIX = "approver-statement:";

async function stepUpApproverOp(
  req: StepUpApproverOp,
): Promise<OffscreenStepUpApproverResponse> {
  await ensureOffscreenDocument();
  const reply = (await chrome.runtime.sendMessage({
    target: OFFSCREEN_TARGET,
    type: OFFSCREEN_STEP_UP_APPROVER,
    ...req,
  })) as OffscreenStepUpApproverResponse | undefined;
  return reply ?? { ok: false, error: "the offscreen document did not answer" };
}

/** Raise the approver prompt and wait. A window that could not be opened, or
 *  was closed, is a denial; only a gesture's PRF output is an approval. */
async function requestApproverConsent(
  view: ApproverConsentRequest,
): Promise<{ approved: boolean; prfOutputB64u?: string }> {
  const consentId = crypto.randomUUID();
  await chrome.storage.session.set({ [`${APPROVER_CONSENT_PREFIX}${consentId}`]: approverConsentRecord(view) });
  const url = `${chrome.runtime.getURL("confirm.html")}?cid=${consentId}&kind=approver`;
  const bounds = await consentWindowBounds(
    view.kind === "stepUp" || view.kind === "decision" ? 700 : 600,
  );
  return new Promise((resolve) => {
    let settled = false;
    const settle = (approved: boolean, prfOutputB64u?: string) => {
      if (settled) return;
      settled = true;
      pendingConsents.delete(consentId);
      void chrome.storage.session.remove(`${APPROVER_CONSENT_PREFIX}${consentId}`);
      // An approval with no PRF output cannot be signed, so it is not one.
      resolve(approved && prfOutputB64u ? { approved: true, prfOutputB64u } : { approved: false });
    };
    pendingConsents.set(consentId, (approved: boolean, _remember: boolean, prfOutputB64u?: string) =>
      settle(approved, prfOutputB64u),
    );
    openConsentWindow({
      url,
      bounds,
      deny: () => settle(false),
      tag: "[pnm approver]",
      what: "approver window",
    });
  });
}

async function approverAudienceGate(origin: string, audience: unknown): Promise<string | null> {
  return pageApproverAudienceRefusal(origin, await readOriginPin(origin), audience);
}

// The approver DID for the pinned relying party. Signs nothing and, once the
// wallet's sealing key exists, prompts for nothing: the DID is only ever this
// community's, so returning it tells the page nothing about any other. The very
// first approver in a wallet needs the sealing key created, which takes the one
// setup gesture.
async function handleApproverIdentity(
  req: RuntimeApproverIdentityRequest,
): Promise<RuntimeApproverIdentityResponse> {
  const audience = req.params?.audience;
  const refusal = await approverAudienceGate(req.origin, audience);
  if (refusal) return { ok: false, error: refusal };
  let reply = await stepUpApproverOp({ op: "identity", audience: audience as string });
  if (!reply.ok && reply.code === STEP_UP_APPROVER_SETUP_REQUIRED) {
    const consent = await requestApproverConsent({
      kind: "setup",
      origin: req.origin,
      audience: audience as string,
    });
    if (!consent.approved) return { ok: false, error: "user denied approver setup" };
    reply = await stepUpApproverOp({
      op: "identity",
      audience: audience as string,
      prfOutputB64u: consent.prfOutputB64u!,
    });
  }
  if (!reply.ok) return { ok: false, error: reply.error };
  return { ok: true, result: { approverDid: String(reply.result.approverDid) } };
}

async function handleApproveStepUp(
  req: RuntimeApproveStepUpRequest,
): Promise<RuntimeApproverStatementResponse> {
  const params = req.params;
  const refusal = await approverAudienceGate(req.origin, params?.audience);
  if (refusal) return { ok: false, error: refusal };
  const stepUpReason = params?.request?.reason;
  if (stepUpReason !== undefined && (typeof stepUpReason !== "string" || stepUpReason.length > 500)) {
    return { ok: false, error: "request.reason must be a string of at most 500 characters" };
  }
  // Every refusal the request can earn, before a human sees anything: the
  // approver offered, `boundTo` the digest of the operation shown.
  const check = await stepUpApproverOp({ op: "check-step-up", params });
  if (!check.ok) return { ok: false, error: check.error };
  const consent = await requestApproverConsent({
    kind: "stepUp",
    origin: req.origin,
    audience: params.audience,
    approverDid: String(check.result.approverDid),
    subject: String(params.request.subject),
    reason: typeof stepUpReason === "string" ? displayText(stepUpReason) : "",
    operation: { type: params.operation.type, payload: params.operation.payload },
    challenge: String(params.request.challenge),
    boundTo: String(check.result.boundTo),
  });
  if (!consent.approved) return { ok: false, error: "user denied the step-up" };
  const signed = await stepUpApproverOp({
    op: "sign-step-up",
    params,
    prfOutputB64u: consent.prfOutputB64u!,
  });
  if (!signed.ok) return { ok: false, error: signed.error };
  const statement = signed.result.statement as Record<string, unknown>;
  const issued: IssuedApproverStatement = {
    statement,
    origin: req.origin,
    audience: params.audience,
    subject: String(params.request.subject),
    challenge: String(params.request.challenge),
    expiresAt: Date.now() + ISSUED_STATEMENT_TTL_MS,
    ...(typeof params.request.sessionId === "string" ? { sessionId: params.request.sessionId } : {}),
  };
  await chrome.storage.session.set({ [`${ISSUED_STATEMENT_PREFIX}${String(statement.id)}`]: issued });
  return { ok: true, result: { statement, approverDid: String(signed.result.approverDid) } };
}

async function handleAttestApprover(
  req: RuntimeAttestApproverRequest,
): Promise<RuntimeApproverStatementResponse> {
  const params = req.params;
  const refusal = await approverAudienceGate(req.origin, params?.audience);
  if (refusal) return { ok: false, error: refusal };
  // Enrolment only: a `decision` statement comes from `approveDecision`, which
  // shows the action and recomputes its digest; a `stepUp` one from
  // `approveStepUp`. The offscreen refuses the same.
  const purposeRefusal = attestApproverPurposeRefusal(params?.purpose);
  if (purposeRefusal) return { ok: false, error: purposeRefusal };
  // The DID is shown on the prompt; with no sealing key yet the enrolment's own
  // gesture creates one, so there is nothing to show until then.
  const known = await stepUpApproverOp({ op: "identity", audience: params.audience });
  const consent = await requestApproverConsent({
    kind: "enrol",
    origin: req.origin,
    audience: params.audience,
    ...(known.ok ? { approverDid: String(known.result.approverDid) } : {}),
    subject: params.subject,
    challenge: params.challenge,
    boundTo: params.boundTo,
  });
  if (!consent.approved) return { ok: false, error: "user denied the approver enrolment" };
  const signed = await stepUpApproverOp({
    op: "sign-enrol",
    params,
    prfOutputB64u: consent.prfOutputB64u!,
  });
  if (!signed.ok) return { ok: false, error: signed.error };
  return {
    ok: true,
    result: {
      statement: signed.result.statement as Record<string, unknown>,
      approverDid: String(signed.result.approverDid),
    },
  };
}

// Enrolling this wallet's approver as one of the member's payment approval
// devices from the community's portal. The gates — the page is the portal by
// the community's DID document, the member is one of the wallet's identities
// there, and the person decides with the approver's gesture before anything is
// signed — are `payments-page.ts`; this wires them up.
const paymentsPageGates = new PaymentsPageGates({
  async active(origin) {
    const active = await siteConnection(origin);
    if (!active.ok) return { ok: false, error: active.error, code: "notConnected" };
    return {
      ok: true,
      vta: { vtaDid: active.conn.vtaDid, ...(active.conn.restBaseUrl ? { restBaseUrl: active.conn.restBaseUrl } : {}) },
    };
  },
  async offscreen(vta, params) {
    await ensureOffscreenDocument();
    const reply = (await chrome.runtime.sendMessage({
      target: OFFSCREEN_TARGET,
      type: OFFSCREEN_PAYMENTS_PAGE,
      vtaDid: vta.vtaDid,
      ...(vta.restBaseUrl ? { restBaseUrl: vta.restBaseUrl } : {}),
      params,
    })) as OffscreenPaymentsPageResponse | undefined;
    return reply ?? { ok: false, error: "the offscreen document did not answer", code: "walletUnavailable" };
  },
  canReach: (url) => hasOriginPermission(url),
  async approverDid(audience) {
    const known = await stepUpApproverOp({ op: "identity", audience });
    return known.ok ? String(known.result.approverDid) : undefined;
  },
  prompt: requestApproverConsent,
  held: {
    async get(enrollmentId) {
      const key = `payments-held:${enrollmentId}`;
      return (await chrome.storage.session.get(key))[key] as HeldEnrolment | undefined;
    },
    async put(h) {
      await chrome.storage.session.set({ [`payments-held:${h.enrollmentId}`]: h });
    },
    async remove(enrollmentId) {
      await chrome.storage.session.remove(`payments-held:${enrollmentId}`);
    },
  },
  signEnrol: (params, prfOutputB64u) => stepUpApproverOp({ op: "sign-enrol", params, prfOutputB64u }),
  now: () => Date.now(),
});

// A VTC administrator's own approver vouching for their task-consent decision
// on one action (attest/0.1, `purpose: decision`). Same shape as a step-up:
// pinned audience, every check before a prompt (the approver exists for this
// community, the decision's `payloadDigest` is the task-consent wire digest of
// the action shown), the action and the approve/deny on the prompt, the
// biometric, the checks again beside the key, and the statement remembered for
// the one decision that may carry it.
async function handleApproveDecision(
  req: RuntimeApproveDecisionRequest,
): Promise<RuntimeApproverStatementResponse> {
  const params = req.params;
  const refusal = await approverAudienceGate(req.origin, params?.audience);
  if (refusal) return { ok: false, error: refusal };
  const reason = params.decision?.reason;
  if (reason !== undefined && (typeof reason !== "string" || reason.length > 500)) {
    return { ok: false, error: "decision.reason must be a string of at most 500 characters" };
  }
  const check = await stepUpApproverOp({ op: "check-decision", params });
  if (!check.ok) return { ok: false, error: check.error };
  const summary = decisionSummaryText(params.action.summary);
  const consent = await requestApproverConsent({
    kind: "decision",
    origin: req.origin,
    audience: params.audience,
    approverDid: String(check.result.approverDid),
    subject: params.subject,
    operation: { type: params.action.type, payload: params.action.payload },
    challenge: params.decision.challenge,
    boundTo: String(check.result.boundTo),
    decision: params.decision.decision,
    ...(reason !== undefined ? { reason: displayText(reason) } : {}),
    ...(summary !== undefined ? { summary } : {}),
    ...(params.action.actionId !== undefined ? { actionId: params.action.actionId } : {}),
  });
  if (!consent.approved) return { ok: false, error: "user denied the decision" };
  const signed = await stepUpApproverOp({
    op: "sign-decision",
    params,
    prfOutputB64u: consent.prfOutputB64u!,
  });
  if (!signed.ok) return { ok: false, error: signed.error };
  const statement = signed.result.statement as Record<string, unknown>;
  const issued: IssuedApproverStatement = {
    statement,
    origin: req.origin,
    audience: params.audience,
    subject: params.subject,
    challenge: params.decision.challenge,
    expiresAt: Date.now() + ISSUED_STATEMENT_TTL_MS,
    purpose: "decision",
    payloadDigest: params.decision.payloadDigest,
    decision: params.decision.decision,
    ...(reason !== undefined ? { reason } : {}),
    ...(params.action.actionId !== undefined ? { actionId: params.action.actionId } : {}),
  };
  await chrome.storage.session.set({ [`${ISSUED_STATEMENT_PREFIX}${String(statement.id)}`]: issued });
  return { ok: true, result: { statement, approverDid: String(signed.result.approverDid) } };
}

// Statements being spent right now. Claimed synchronously, before the first
// `await`: the read of the issued record and its removal are separate storage
// calls, and two requests carrying one statement could otherwise both read it
// before either removed it — one approval, two signatures. A spent statement
// stays claimed (its record is gone anyway); a refused one is released.
const statementsInFlight = new Set<string>();
const STATEMENT_IN_USE = "that approver statement is already being used";

function claimStatement(key: string | undefined): boolean {
  if (key === undefined) return true; // refused below: there is no statement
  if (statementsInFlight.has(key)) return false;
  statementsInFlight.add(key);
  return true;
}

function releaseStatement(key: string | undefined): void {
  if (key !== undefined) statementsInFlight.delete(key);
}

// The task-consent decision 0.2 around a statement `approveDecision` just
// issued: signed once, without a second prompt, exactly when it carries that
// statement unchanged with what the human was shown. Any decision claiming
// `approverSigned` evidence that is not that is refused, never prompted for.
async function handleSignApproverDecision(
  req: RuntimeSignTrustTaskRequest,
  vtaDid: string,
  restBaseUrl: string | undefined,
): Promise<RuntimeSignTrustTaskResponse> {
  const id = decisionStatementId(req.params.envelope);
  const key = id ? `${ISSUED_STATEMENT_PREFIX}${id}` : undefined;
  if (!claimStatement(key)) return { ok: false, error: STATEMENT_IN_USE };
  let spent = false;
  try {
    const issued = key
      ? ((await chrome.storage.session.get(key))[key] as IssuedApproverStatement | undefined)
      : undefined;
    const refusal = decisionResponseRefusal(req.params.envelope, issued, req.origin, req.params.asDid);
    if (refusal) return { ok: false, error: refusal };
    const recipient = (req.params.envelope as { recipient: string }).recipient;
    const bindingRefusal = pageSignBindingRefusal(req.origin, await readOriginPin(req.origin), recipient);
    if (bindingRefusal) return { ok: false, error: bindingRefusal };
    // Spent before signing: the statement backs one decision, once.
    await chrome.storage.session.remove(key!);
    spent = true;
  } finally {
    if (!spent) releaseStatement(key);
  }
  await ensureOffscreenDocument();
  return (await chrome.runtime.sendMessage({
    target: OFFSCREEN_TARGET,
    type: OFFSCREEN_SIGN_TRUST_TASK,
    vtaDid,
    restBaseUrl,
    params: req.params,
  })) as RuntimeSignTrustTaskResponse;
}

// The approve-response 0.7 around a statement `approveStepUp` just issued. It
// is the ceremony's second half, so it is signed without a second prompt — the
// human approved this operation on the approver prompt a moment ago — but only
// when it carries that statement unchanged, for the same origin, relying party,
// subject and challenge, signed as the subject, and only once. Anything else of
// this type is refused exactly as `pageSignRefusal` refuses every approval.
async function handleSignApproverResponse(
  req: RuntimeSignTrustTaskRequest,
  vtaDid: string,
  restBaseUrl: string | undefined,
): Promise<RuntimeSignTrustTaskResponse> {
  const id = approverResponseStatementId(req.params.envelope);
  const key = id ? `${ISSUED_STATEMENT_PREFIX}${id}` : undefined;
  if (!claimStatement(key)) return { ok: false, error: STATEMENT_IN_USE };
  let spent = false;
  try {
    const issued = key
      ? ((await chrome.storage.session.get(key))[key] as IssuedApproverStatement | undefined)
      : undefined;
    const refusal = approverResponseRefusal(req.params.envelope, issued, req.origin, req.params.asDid);
    if (refusal) return { ok: false, error: refusal };
    const recipient = (req.params.envelope as { recipient: string }).recipient;
    const bindingRefusal = pageSignBindingRefusal(req.origin, await readOriginPin(req.origin), recipient);
    if (bindingRefusal) return { ok: false, error: bindingRefusal };
    // Spent before signing: a second request for the same statement finds
    // nothing, whatever happens to this one.
    await chrome.storage.session.remove(key!);
    spent = true;
  } finally {
    if (!spent) releaseStatement(key);
  }
  await ensureOffscreenDocument();
  return (await chrome.runtime.sendMessage({
    target: OFFSCREEN_TARGET,
    type: OFFSCREEN_SIGN_TRUST_TASK,
    vtaDid,
    restBaseUrl,
    params: req.params,
  })) as RuntimeSignTrustTaskResponse;
}

// Operator-configured defaults a page may prefill (e.g. the step-up VTA).
// Does the active VTA have an approver identity, and is its inbox open?
async function handleApproverState(): Promise<RuntimeApproverStateResponse> {
  const vtaDid = await readActiveVtaDid();
  // No active VTA means no approver to speak of — not an error, just nothing.
  if (!vtaDid) return { ok: true, result: { minted: false, running: false } };
  await ensureOffscreenDocument();
  return (await chrome.runtime.sendMessage({
    target: OFFSCREEN_TARGET,
    type: OFFSCREEN_APPROVER_STATE,
    vtaDid,
  })) as RuntimeApproverStateResponse;
}

/** How much of a stage-1 body to keep. The DID sits in the first line of a
 *  did:webvh log; anything larger than this is not an answer we understand,
 *  and reading it all would be an unbounded read of somebody else's server. */
const AGENT_NAME_BODY_LIMIT = 256 * 1024;

/** Stage 1 of agent-name resolution, in browser shape.
 *
 *  `Accept` lists JSON first and `text/html` last: a name server that content-
 *  negotiates properly answers a machine with JSON, while one that only knows
 *  "is this a browser?" — the webvh hosting service asks exactly that — sees
 *  `text/html` in the list and answers with an ordinary same-origin redirect to
 *  the DID's log. Both forms are readable here; the bare `did:` Location that
 *  neither header would shake loose is not.
 */
async function fetchAgentName(url: string): Promise<{
  status: number;
  url: string;
  body?: string;
}> {
  const shown = url.replace(/^https?:\/\//, "");
  let res: Response;
  try {
    // R1.2: every outbound fetch gets a timeout, applied where fetch is used
    // rather than left to the caller.
    res = await fetch(url, {
      method: "GET",
      headers: { Accept: "application/json, application/did+json;q=0.9, text/html;q=0.8" },
      redirect: "follow",
      signal: AbortSignal.timeout(15_000),
    });
  } catch (e) {
    // A `TypeError` here is indistinguishable between "host unreachable" and
    // "Chrome refused the did: redirect", so the message covers both and names
    // the way out — pasting the DID always works.
    throw new AgentNameError(
      AGENT_NAME_UNREADABLE,
      `Could not read ${shown}: ${e instanceof Error ? e.message : String(e)}. ` +
        `Either the name's server is unreachable, or it answered with a bare ` +
        `did: redirect, which a browser is not allowed to read — paste the full ` +
        `did:… instead.`,
    );
  }

  // Defence in depth: `redirect: "follow"` above should make this unreachable,
  // but an opaque redirect is a status-0 response with no headers and no body,
  // and silently reporting that as "HTTP 0, no DID" would blame the server.
  if (res.type === "opaqueredirect") {
    throw new AgentNameError(
      AGENT_NAME_UNREADABLE,
      `${shown} answered with a redirect the browser will not expose. ` +
        `Paste the full did:… instead.`,
    );
  }

  const body = await readCapped(res, AGENT_NAME_BODY_LIMIT);
  return { status: res.status, url: res.url || url, ...(body ? { body } : {}) };
}

/** Read at most `limit` characters, then hang up.
 *
 *  R1.2's foreign-fetch profile: this is a URL an outside party controls, so
 *  the cap has to be enforced *while* reading. `text()` then `slice()` would
 *  have downloaded the whole thing first, which is the same unbounded read
 *  wearing a cap. `content-length` is no substitute either — a server that
 *  omits it is exactly the one worth defending against. */
async function readCapped(res: Response, limit: number): Promise<string> {
  const reader = res.body?.getReader();
  // No body stream (a 304, or a stubbed Response in a test) — nothing to cap.
  if (!reader) return (await res.text()).slice(0, limit);
  const decoder = new TextDecoder();
  let out = "";
  try {
    while (out.length < limit) {
      const { done, value } = await reader.read();
      if (done) break;
      out += decoder.decode(value, { stream: true });
    }
  } finally {
    // Cancel rather than drain: an over-long body is one we have stopped
    // reading, and leaving the stream open holds the connection.
    await reader.cancel().catch(() => {});
  }
  return out.slice(0, limit);
}

/**
 * Turn an agent name into the DID it names.
 *
 * Runs here rather than in the popup because stage 1 is a cross-origin request
 * that needs the host permission, and because the DID it produces is fed
 * straight into DID resolution.
 *
 * **The redirect is followed, deliberately.** `redirect: "manual"` looks like
 * the right call — the `Location` header is the reference implementation's
 * answer — but a browser never gets to see that header: a manual redirect is
 * delivered as an opaque-redirect response with status 0 and no headers, and
 * when the target is a `did:` URI Chrome refuses the request outright down in
 * the network stack (`net::ERR_UNSAFE_REDIRECT`), which is where the raw
 * "Failed to fetch" this replaces came from. So we send a browser-shaped
 * `Accept`, let fetch follow whatever the server offers a browser, and read
 * the DID out of where it landed. See the long note in `agent-name.ts`.
 */
async function handleResolveAgentName(
  req: RuntimeResolveAgentNameRequest,
): Promise<RuntimeResolveAgentNameResponse> {
  try {
    const { did, name } = await resolveAgentName(req.name, {
      fetchName: fetchAgentName,
      resolveDid: async (did) => {
        const reply = await handleVerifyRpDid({ type: RUNTIME_VERIFY_RP_DID, did });
        if (!reply.ok) return { resolved: false, error: reply.error };
        return {
          resolved: reply.result.resolved,
          ...(reply.result.alsoKnownAs ? { alsoKnownAs: reply.result.alsoKnownAs } : {}),
          ...(reply.result.error ? { error: reply.result.error } : {}),
        };
      },
    });
    return { ok: true, result: { did, name: name.canonical } };
  } catch (e) {
    if (e instanceof AgentNameError) {
      return { ok: false, error: e.message, code: e.code };
    }
    throw e;
  }
}

// Resolve + verify an RP DID on behalf of the consent prompt. The popup
// posts this after rendering and updates the verification badge with the
// result. Routed through the offscreen because did:webvh resolution needs
// dynamic import + DOM, which a service worker lacks.
async function handleVerifyRpDid(
  req: RuntimeVerifyRpDidRequest,
): Promise<RuntimeVerifyRpDidResponse> {
  await ensureOffscreenDocument();
  const reply = (await chrome.runtime.sendMessage({
    target: OFFSCREEN_TARGET,
    type: OFFSCREEN_VERIFY_DID,
    did: req.did,
    vta: await didResolverVta(),
  })) as { ok: true; result: VerifyRpDidResult } | { ok: false; error: string };
  if (reply.ok) return { ok: true, result: reply.result };
  return { ok: false, error: reply.error };
}

// Vault — list (M1). The popup asks for the current VTA's vault entries
// (metadata view only); we forward to the offscreen doc which loads the
// holder identity (DOM-bound WebAuthn-PRF unwrap), resolves the VTA's
// keyAgreement, and runs the auth + trust-task POST round-trip.
async function handleVaultList(
  req: RuntimeVaultListRequest,
  /** The agent to ask: a site's own (`siteConnection`), else the active. */
  conn?: VaultActive,
): Promise<RuntimeVaultListResponse> {
  // Pull the active VTA's vtaDid + restBaseUrl from the popup's
  // persisted connection store. The popup writes the v3 multi-VTA
  // shape; background reads it via `readActiveConnection`.
  const active = conn ? { ok: true as const, conn } : await readActiveConnection();
  if (!active.ok) return { ok: false, error: active.error };

  await ensureOffscreenDocument();
  const reply = (await chrome.runtime.sendMessage({
    target: OFFSCREEN_TARGET,
    type: OFFSCREEN_VAULT_LIST,
    vtaDid: active.conn.vtaDid,
    restBaseUrl: active.conn.restBaseUrl,
    ...(req.filter ? { filter: req.filter } : {}),
  })) as RuntimeVaultListResponse;
  return reply;
}

// Vault — upsert / delete / release (M2A.5). All three share the
// active-connection lookup from RUNTIME_VAULT_LIST and forward to
// offscreen so the holder identity + DIDComm packing/unpacking happens
// where the X25519 private key lives.
// `restBaseUrl` is `""` for a DIDComm-only VTA (no #vta-rest advertised). The
// offscreen `getVtaSession` treats an empty base URL as "no REST" and resolves
// the transport (DIDComm) from the VTA's advertised services.
type VaultActive = { vtaDid: string; restBaseUrl: string };

async function readActiveConnection(): Promise<
  | { ok: true; conn: VaultActive }
  | { ok: false; error: string }
> {
  const connection = await readActiveConnectionRaw();
  if (!connection) {
    return { ok: false, error: "no active VTA connection — connect first" };
  }
  return usableConnection(connection);
}

/**
 * The agent that answers for `origin`: the one the site's approved sign-in
 * went through (recorded on its origin pin), while the wallet is still
 * onboarded to it; otherwise the active agent.
 *
 * A site knows the member as an identity one agent holds. Its step-ups, the
 * signatures it asks for as that identity, and its portal reads have to reach
 * that agent — sending them to whichever agent is active signs as the wrong
 * identity or finds none. The pin is written only after an approved sign-in,
 * in storage content scripts cannot reach (`setAccessLevel`), so a page cannot
 * steer which agent answers it.
 */
async function siteConnection(
  origin: string | undefined,
): Promise<{ ok: true; conn: VaultActive } | { ok: false; error: string }> {
  const agentDid = origin ? (await readOriginPin(origin))?.agentDid : undefined;
  if (agentDid) {
    const connection = await readConnectionRaw(agentDid);
    // Forgotten since: the site signed in through an agent this wallet no
    // longer holds, so there is no identity to answer as but the active one's.
    if (connection) return usableConnection(connection);
  }
  return readActiveConnection();
}

function usableConnection(connection: {
  vtaDid: string;
  restBaseUrl?: string;
  mediatorDid?: string;
  tspMediatorDid?: string;
}): { ok: true; conn: VaultActive } | { ok: false; error: string } {
  // A usable transport is TSP, DIDComm or REST — vault/context/dids tasks run
  // over whichever the VTA advertises (`buildVtaSession`). Requiring REST
  // blocked DIDComm-only VTAs; requiring REST or DIDComm blocked a did:webs VTA
  // that advertises TSP alone.
  if (!connection.restBaseUrl && !connection.mediatorDid && !connection.tspMediatorDid) {
    return {
      ok: false,
      error: "active VTA advertises no usable transport (TSPTransport, DIDCommMessaging or VTARest)",
    };
  }
  return { ok: true, conn: { vtaDid: connection.vtaDid, restBaseUrl: connection.restBaseUrl ?? "" } };
}

/** Read the popup's persisted connection state from chrome.storage and
 *  return the active VTA's Connection record, or `null` if there's no
 *  active VTA (fresh install, post-Disconnect, or storage hasn't
 *  migrated yet). Used by the helpers above + by paths that need the
 *  vtaDid even when REST isn't advertised (e.g. startInbound's
 *  DIDComm-only inbox).
 *
 *  Reads the v3 multi-VTA shape; v2's single-Connection shape is
 *  migrated by the popup's zustand-persist `migrate` callback on its
 *  first run after upgrade, so background doesn't need a separate
 *  fallback. */
async function readActiveConnectionRaw(): Promise<
  { vtaDid: string; restBaseUrl?: string; mediatorDid?: string; tspMediatorDid?: string } | null
> {
  return readConnectionRaw();
}

/** One onboarded agent's connection record, or the active agent's when
 *  `vtaDid` is omitted; `null` when there is no such agent. */
async function readConnectionRaw(vtaDid?: string): Promise<
  { vtaDid: string; restBaseUrl?: string; mediatorDid?: string; tspMediatorDid?: string } | null
> {
  const stored = await chrome.storage.local.get("pnm-connection/v3");
  const raw = stored["pnm-connection/v3"];
  if (typeof raw !== "string") return null;
  let parsed:
    | {
        state?: {
          connections?: {
            activeVtaDid?: string | null;
            vtas?: {
              [vtaDid: string]: {
                vtaDid: string;
                restBaseUrl?: string;
                mediatorDid?: string;
                tspMediatorDid?: string;
              };
            };
          };
        };
      }
    | undefined;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return null;
  }
  const connections = parsed?.state?.connections;
  const wanted = vtaDid ?? connections?.activeVtaDid;
  if (!wanted) return null;
  // Own keys only: a DID that happens to name an inherited property is not an
  // agent this wallet holds.
  if (!connections?.vtas || !Object.prototype.hasOwnProperty.call(connections.vtas, wanted)) return null;
  const entry = connections.vtas[wanted];
  if (!entry?.vtaDid) return null;
  return {
    vtaDid: entry.vtaDid,
    ...(entry.restBaseUrl ? { restBaseUrl: entry.restBaseUrl } : {}),
    ...(entry.mediatorDid ? { mediatorDid: entry.mediatorDid } : {}),
    ...(entry.tspMediatorDid ? { tspMediatorDid: entry.tspMediatorDid } : {}),
  };
}

/** Every agent this wallet is onboarded to, and its REST base. */
async function readConnectionsRaw(): Promise<Array<{ vtaDid: string; restBaseUrl?: string }>> {
  const stored = await chrome.storage.local.get("pnm-connection/v3");
  const raw = stored["pnm-connection/v3"];
  if (typeof raw !== "string") return [];
  try {
    const parsed = JSON.parse(raw) as {
      state?: { connections?: { vtas?: Record<string, { vtaDid?: string; restBaseUrl?: string }> } };
    };
    return Object.values(parsed.state?.connections?.vtas ?? {})
      .filter((v): v is { vtaDid: string; restBaseUrl?: string } => typeof v?.vtaDid === "string")
      .map((v) => ({ vtaDid: v.vtaDid, ...(v.restBaseUrl ? { restBaseUrl: v.restBaseUrl } : {}) }));
  } catch {
    return [];
  }
}

async function handleVaultUpsert(
  req: RuntimeVaultUpsertRequest,
): Promise<RuntimeVaultUpsertResponse> {
  const c = await readActiveConnection();
  if (!c.ok) return { ok: false, error: c.error };
  await ensureOffscreenDocument();
  // Strip the runtime `type` tag — the OFFSCREEN_* envelope carries the
  // task type on its own.
  const { type: _t, ...body } = req;
  return (await chrome.runtime.sendMessage({
    target: OFFSCREEN_TARGET,
    type: OFFSCREEN_VAULT_UPSERT,
    vtaDid: c.conn.vtaDid,
    restBaseUrl: c.conn.restBaseUrl,
    body,
  })) as RuntimeVaultUpsertResponse;
}

async function handleVaultDelete(
  req: RuntimeVaultDeleteRequest,
): Promise<RuntimeVaultDeleteResponse> {
  const c = await readActiveConnection();
  if (!c.ok) return { ok: false, error: c.error };
  await ensureOffscreenDocument();
  const { type: _t, ...body } = req;
  return (await chrome.runtime.sendMessage({
    target: OFFSCREEN_TARGET,
    type: OFFSCREEN_VAULT_DELETE,
    vtaDid: c.conn.vtaDid,
    restBaseUrl: c.conn.restBaseUrl,
    body,
  })) as RuntimeVaultDeleteResponse;
}

async function handleVaultRelease(
  req: RuntimeVaultReleaseRequest,
): Promise<RuntimeVaultReleaseResponse> {
  const c = await readActiveConnection();
  if (!c.ok) return { ok: false, error: c.error };
  await ensureOffscreenDocument();
  const { type: _t, ...body } = req;
  return (await chrome.runtime.sendMessage({
    target: OFFSCREEN_TARGET,
    type: OFFSCREEN_VAULT_RELEASE,
    vtaDid: c.conn.vtaDid,
    restBaseUrl: c.conn.restBaseUrl,
    body,
  })) as RuntimeVaultReleaseResponse;
}

async function handleVaultProxyLogin(
  req: RuntimeVaultProxyLoginRequest,
): Promise<RuntimeVaultProxyLoginResponse> {
  const c = await readActiveConnection();
  if (!c.ok) return { ok: false, error: c.error };
  await ensureOffscreenDocument();
  const { type: _t, ...body } = req;
  return (await chrome.runtime.sendMessage({
    target: OFFSCREEN_TARGET,
    type: OFFSCREEN_VAULT_PROXY_LOGIN,
    vtaDid: c.conn.vtaDid,
    restBaseUrl: c.conn.restBaseUrl,
    body,
  })) as RuntimeVaultProxyLoginResponse;
}

// Page-world variant of vault/list. The RP page calls
// `window.vtaWallet.vaultList(...)` → content script relays as a
// `RUNTIME_VAULT_LIST_PAGE` envelope with `{ params, origin }`. We
// translate the page-side params subset (targetDid /
// targetOriginPrefix / secretKind) into the popup-style
// `RUNTIME_VAULT_LIST` filter and reuse the existing offscreen
// pipeline. Because the provider is injected into every page
// (`<all_urls>`), enumerating vault entries is gated behind an explicit
// user-consent prompt that names the requesting origin — otherwise any
// site could silently read the user's vault contents.
async function handleVaultListPage(
  req: RuntimeVaultListPageRequest,
): Promise<RuntimeVaultListResponse> {
  const approved = await gatedConsent({
    origin: req.origin,
    action: "See your wallet's vault entries",
    ...(req.params.targetDid ? { rpDid: req.params.targetDid } : {}),
  });
  if (!approved) return { ok: false, error: "vault list denied by user" };

  return handleVaultList({
    type: RUNTIME_VAULT_LIST,
    filter: {
      ...(req.params.targetDid !== undefined ? { targetDid: req.params.targetDid } : {}),
      ...(req.params.targetOriginPrefix !== undefined
        ? { targetOriginPrefix: req.params.targetOriginPrefix }
        : {}),
      ...(req.params.secretKind !== undefined ? { secretKind: req.params.secretKind } : {}),
    },
  });
}

// Page-world variant of vault/proxy-login. The RP page calls
// `window.vtaWallet.proxyLogin(...)` → content script relays as a
// `RUNTIME_VAULT_PROXY_LOGIN_PAGE` envelope with `{ params, origin }`.
// We unwrap the params and reuse the same offscreen pipeline as the
// popup-initiated path.
//
// Origin pinning follows `login()`'s rule (M5) when the page names a target
// DID: a changed target re-prompts loudly, and an approved sign-in pins the
// origin to it. That pin is what `signTrustTask` — including the `asDid`
// path this sign-in exists to enable — is bound to. The origin/entry match is
// still not enforced beyond the persona binding; the wallet's ProxyLogin
// capability + the per-entry context-scope check on the VTA side are the
// trust anchors for that.
async function handleVaultProxyLoginPage(
  req: RuntimeVaultProxyLoginPageRequest,
): Promise<RuntimeVaultProxyLoginResponse> {
  // `<all_urls>` injection means any page can invoke this. Minting a SIOP
  // id_token and signing in on the user's behalf is a privileged action,
  // so require explicit consent naming the requesting origin + target RP.
  const target = req.params.target as { kind?: string; did?: string } | undefined;
  const targetDid = target?.kind === "did" ? target.did : undefined;

  // Resolve the entry BEFORE prompting. Which prompt to raise depends on
  // whether this site already has a persona bound, and a page that calls this
  // with no VTA connected should fail without raising one at all.
  //
  // At the agent this site signed in through — an entry id is that agent's.
  const site = await siteConnection(req.origin);
  if (!site.ok) return { ok: false, error: site.error };
  const resolved = await resolveProfileEntry(req.origin, site.conn, req.params.entryId);
  if (!resolved.ok) return { ok: false, error: resolved.error };

  // M5, as in `handleLogin`: a target that differs from the one pinned for
  // this origin gets the loud prompt, and only an approval pins — with the
  // agent the sign-in goes through.
  const pin = targetDid ? await checkOriginPin(req.origin, targetDid) : undefined;
  const changedFromRpDid = pin?.rpDidChanged ? pin.pinnedRpDid : undefined;
  const pinOnApproval = async (agentDid: string) => {
    if (targetDid) await pinOrigin(req.origin, targetDid, agentDid);
  };

  if (resolved.entryId) {
    const approved = await gatedConsent({
      origin: req.origin,
      action: "Sign in via your VTA (proxied SIOP)",
      ...(targetDid ? { rpDid: targetDid } : {}),
      ...(changedFromRpDid ? { changedFromRpDid } : {}),
    });
    if (!approved) return { ok: false, error: "proxy-login denied by user" };
    await pinOnApproval(site.conn.vtaDid);
    return dispatchProxyLogin({ ...req.params, entryId: resolved.entryId }, site.conn);
  }

  // First sign-in at this site: nothing is bound yet, so the prompt also asks
  // which persona to use and we bind the answer.
  //
  // `requestConsent`, NOT `gatedConsent`. The trusted-origin short-circuit is
  // wrong here for the same reason it is wrong for task consent: a "remember
  // this site" tick made against an earlier sign-in meant "you may log me in as
  // the identity I already chose for you". It cannot mean "you may choose a new
  // identity for me and bind it silently" — that decision has never been put to
  // the operator, and binding a persona is the one thing this whole prompt
  // exists to ask about.
  const decision = await requestConsent({
    origin: req.origin,
    action: "Sign in via your VTA (proxied SIOP)",
    chooseProfile: true,
    ...(targetDid ? { rpDid: targetDid } : {}),
    ...(changedFromRpDid ? { changedFromRpDid } : {}),
  });
  if (!decision.approved || !decision.selectedDid) {
    // An approval with no persona is not an approval of anything — the surface
    // cannot produce one (Approve is disabled until a persona is picked), so
    // this is either a denial or a malformed reply. Both deny.
    return { ok: false, error: "proxy-login denied by user" };
  }

  // A new binding is made at the active agent (`bindProfileEntry`), so that is
  // the agent this site now signs in through.
  const active = await readActiveConnection();
  if (!active.ok) return { ok: false, error: active.error };
  const bound = await bindProfileEntry(req.origin, decision.selectedDid, targetDid);
  if (!bound.ok) return { ok: false, error: bound.error };
  await pinOnApproval(active.conn.vtaDid);

  if (decision.remember) await trustOrigin(req.origin, targetDid);

  const result = await dispatchProxyLogin({ ...req.params, entryId: bound.entryId }, active.conn);
  if (!result.ok) {
    // The likeliest cause of a failure on the very first sign-in is the one
    // thing this wallet cannot fix: the relying party has never heard of this
    // persona. Say so, and name the DID — the prompt said this might happen,
    // and this is where the operator finds out it did. The entry is kept: it is
    // correct, and deleting it would make the retry-after-enrolment path ask
    // them to choose an identity all over again.
    return {
      ok: false,
      error:
        `${result.error} — this was the first sign-in as ${decision.selectedDid}. ` +
        `If ${req.origin} refused it, that identity needs to be on the site's access list.`,
    };
  }
  return result;
}

/**
 * Which persona this site knows the user as — resolve, or bind one.
 *
 * Split out of the sign-in because an RP whose `/auth/challenge` is bound to
 * the persona DID needs that DID *before* it can ask for a nonce, and so cannot
 * reach it through `proxyLogin` at all. The route it had was `vaultList()`,
 * which discloses every entry to answer a question about one.
 *
 * ## Two prompts on a first sign-in, and why that is the right number
 *
 * A page that binds and then signs in raises the picker here and the sign-in
 * consent in `handleVaultProxyLoginPage` — two decisions the first time, one
 * every time after. Folding the second into the first would mean this call,
 * which mints nothing and issues no session, silently pre-authorizing one that
 * does. First contact with a site is the place to ask twice; every later
 * sign-in is a single prompt, and the operator can still tick "remember".
 *
 * Nothing is minted here, and no session is issued. The result is a DID the
 * site is about to be told anyway, and the id of the entry holding it.
 */
async function handleWalletProfile(
  req: RuntimeWalletProfileRequest,
): Promise<RuntimeWalletProfileResponse> {
  const target = req.params.target as { kind?: string; did?: string } | undefined;
  const targetDid = target?.kind === "did" ? target.did : undefined;

  const site = await siteConnection(req.origin);
  if (!site.ok) return { ok: false, error: site.error };
  const resolved = await resolveProfileEntry(req.origin, site.conn);
  if (!resolved.ok) return { ok: false, error: resolved.error };

  if (resolved.entryId) {
    // Already bound. No prompt: this discloses one DID, to the site that DID
    // exists for, which is about to receive it inside an id_token anyway. A
    // prompt here would be asking the operator to re-approve a decision they
    // already made, which is how prompts stop being read.
    const did = await principalDidFor(req.origin, resolved.entryId, site.conn);
    if (!did.ok) return { ok: false, error: did.error };
    return { ok: true, result: { did: did.did, entryId: resolved.entryId, bound: false } };
  }

  // `requestConsent`, not `gatedConsent` — see handleVaultProxyLoginPage. A
  // remembered origin has consented to being signed in as an identity already
  // chosen, never to a new one being chosen for it.
  const decision = await requestConsent({
    origin: req.origin,
    action: "Choose the identity this site knows you as",
    chooseProfile: true,
    ...(targetDid ? { rpDid: targetDid } : {}),
  });
  if (!decision.approved || !decision.selectedDid) {
    return { ok: false, error: "identity selection denied by user" };
  }

  const bound = await bindProfileEntry(req.origin, decision.selectedDid, targetDid);
  if (!bound.ok) return { ok: false, error: bound.error };
  if (decision.remember) await trustOrigin(req.origin, targetDid);

  return {
    ok: true,
    result: { did: decision.selectedDid, entryId: bound.entryId, bound: true },
  };
}

/**
 * The persona DID an already-bound entry acts as.
 *
 * `principalDid` is maintainer-derived, so it is read back from the VTA rather
 * than reconstructed here: the wallet seals the secret and never sees it again,
 * and an entry whose secret was rotated at the VTA would otherwise report a DID
 * it no longer signs as.
 */
async function principalDidFor(
  origin: string,
  entryId: string,
  conn: VaultActive,
): Promise<{ ok: true; did: string } | { ok: false; error: string }> {
  const listed = await handleVaultList({
    type: RUNTIME_VAULT_LIST,
    filter: { secretKind: PROFILE_SECRET_KIND, targetOriginPrefix: origin },
  }, conn);
  if (!listed.ok) return { ok: false, error: listed.error };
  const entry = listed.result.entries.find((e) => e.id === entryId);
  if (!entry?.principalDid) {
    // An entry with no principalDid cannot mint an id_token, so returning it
    // would hand the page a DID-shaped hole that fails at `/auth/challenge`
    // with nothing pointing back here.
    return { ok: false, error: `vault entry ${entryId} names no persona DID` };
  }
  return { ok: true, did: entry.principalDid };
}

/** Send a resolved proxy-login to the offscreen document, where the holder
 *  identity and the DIDComm unpacking live. */
async function dispatchProxyLogin(
  params: ProxyLoginParams & { entryId: string },
  /** The agent holding `entryId`. */
  conn: VaultActive,
): Promise<RuntimeVaultProxyLoginResponse> {
  await ensureOffscreenDocument();
  return (await chrome.runtime.sendMessage({
    target: OFFSCREEN_TARGET,
    type: OFFSCREEN_VAULT_PROXY_LOGIN,
    vtaDid: conn.vtaDid,
    restBaseUrl: conn.restBaseUrl,
    body: params,
  })) as RuntimeVaultProxyLoginResponse;
}

/**
 * Which vault entry a page-initiated proxy login should use.
 *
 * `suppliedEntryId` is honoured as-is — that is the pre-existing contract, and
 * an id the page holds came either from `vaultList()` (which had its own
 * consent prompt) or from `walletProfile()` (which handed back this site's own
 * entry). Otherwise the entry comes from the origin the *browser* attested,
 * never from anything the page said about itself.
 *
 * `entryId: undefined` with `ok: true` means "this site has no persona yet",
 * which is a first-use prompt, not an error.
 */
async function resolveProfileEntry(
  origin: string,
  conn: VaultActive,
  suppliedEntryId?: string,
): Promise<{ ok: true; entryId?: string } | { ok: false; error: string }> {
  if (suppliedEntryId) return { ok: true, entryId: suppliedEntryId };

  const listed = await handleVaultList({
    type: RUNTIME_VAULT_LIST,
    // `targetOriginPrefix` narrows the set the VTA sends back; it does NOT
    // decide the answer. A prefix is not an origin — `https://example.com` is a
    // prefix of `https://example.com.evil.test` — so `matchProfileEntry` does
    // the actual match locally, with `===`, on the attested origin.
    filter: { secretKind: PROFILE_SECRET_KIND, targetOriginPrefix: origin },
  }, conn);
  if (!listed.ok) return { ok: false, error: listed.error };

  const match = matchProfileEntry(listed.result.entries, origin);
  return { ok: true, ...(match ? { entryId: match.id } : {}) };
}

/**
 * Bind the persona the operator picked to `origin`, as a vault entry
 * (`bindProfile`, shared with the trigger-link sign-in's join step).
 */
async function bindProfileEntry(
  origin: string,
  did: string,
  rpDid: string | undefined,
): Promise<{ ok: true; entryId: string } | { ok: false; error: string }> {
  return bindProfile(
    {
      listDids: async () => {
        const r = await handleListDids({ type: RUNTIME_LIST_DIDS });
        if (!r.ok) throw new Error(r.error);
        return r.result.dids;
      },
      deriveSigningKeyIds: async (d) => {
        const r = await handleDeriveSigningKeyId({ type: RUNTIME_DERIVE_SIGNING_KEY_ID, did: d });
        if (!r.ok) throw new Error(r.error);
        return r.result;
      },
      upsert: async (body) => {
        const r = await handleVaultUpsert({ type: RUNTIME_VAULT_UPSERT, ...body });
        if (!r.ok) throw new Error(r.error);
        return { entryId: r.result.entry.id };
      },
    },
    { origin, did, ...(rpDid ? { rpDid } : {}) },
  );
}

// Authenticated POST proxied through the wallet (host permission → no CORS).
async function handleApiPost(req: RuntimeApiPostRequest): Promise<RuntimeApiGetResponse> {
  const base = req.params.baseUrl.replace(/\/+$/, "");
  await assertProxyTarget(req.origin, base + req.params.path);
  const res = await proxyFetch(base + req.params.path, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      authorization: `Bearer ${req.params.accessToken}`,
    },
    body: JSON.stringify(req.params.body),
  });
  const text = await res.text();
  let body: unknown;
  try {
    body = JSON.parse(text);
  } catch {
    body = text;
  }
  return { ok: true, result: { status: res.status, body } };
}


// ── Origin provenance helpers ────────────────────────────────────────────────

/**
 * Message types a *web page* can originate, via the content-script relay.
 *
 * For these — and only these — the origin is a security decision, so it must be
 * the browser's, not the body's. Extension-internal traffic (popup, options,
 * confirm window, offscreen) carries no page origin and is not listed.
 */
const PAGE_FACING_TYPES: ReadonlySet<string> = new Set(PAGE_FACING_RUNTIME_TYPES);

// ─── Wallet sign-in from a trigger link (VTI spec 7a; contract C2/C3) ───
//
// The content script reports a person's click on a trigger link. The worker
// re-parses it, records the link and the browser-attested origin under a fresh
// flow id in `chrome.storage.session` (memory only, gone with the browser
// session), and opens the sign-in window. The window drives the flow by id;
// the link and the origin never come from it. Nothing is answered to the page.

const SIGN_IN_FLOW_PREFIX = "sign-in-flow:";

interface SignInFlowRecord {
  link: string;
  /** The browser-attested origin of the page the code was clicked on. Absent
   *  only for a pasted code, which says so with `pasted`. */
  origin?: string;
  pasted?: true;
  intent?: "join";
}

async function handleTriggerLink(msg: RuntimeTriggerLinkRequest, tabId: number | undefined): Promise<void> {
  const link = typeof msg.link === "string" ? msg.link : "";
  // The content script's shape gate (link host, `/t`, fragment), held again.
  if (!isTriggerLinkShaped(link)) return;
  const parsed = parseTriggerLink(link, { now: Math.floor(Date.now() / 1000) });
  // Text that is not a trigger link is not ours. The content script already
  // let it navigate; this is the same rule, held again.
  if (!parsed.ok && parsed.outcome === "pass-on") return;
  // The wallet was disconnected after the page loaded, so the content script
  // took a click there is no wallet for. Finish the navigation it prevented —
  // to the link host's no-wallet page, as with no plugin installed (C2).
  if (!(await readActiveConnection()).ok) {
    if (tabId !== undefined) await chrome.tabs.update(tabId, { url: link }).catch(() => undefined);
    return;
  }
  // A step-up handed to the person (VTI-LNK-125 – 131) is not a sign-in: no
  // window of its own, the approver prompt, and the outcome as a notice.
  if (parsed.ok && parsed.link.flow?.spec.name === "step-up") {
    void runStepUpLink(link).then(notifyStepUpOutcome);
    return;
  }
  await openSignInWindow({
    link: msg.link,
    origin: msg.origin,
    ...(msg.intent === "join" ? { intent: "join" as const } : {}),
  });
}

/**
 * A `sign-in` code the person pasted into the popup. There is no page, so no
 * origin is recorded and the flow is told it was pasted (`sign-in-flows.ts`):
 * a community already in the wallet's records only, no screen skipped, the
 * number typed by the person. This is how the key of an assistant that has no
 * page on the portal (`vtc-mcp`'s `vtc_sign_in`) is signed in.
 */
async function openPastedSignIn(link: string): Promise<void> {
  await openSignInWindow({ link, pasted: true });
}

async function openSignInWindow(record: SignInFlowRecord): Promise<void> {
  const flowId = crypto.randomUUID();
  await chrome.storage.session.set({ [`${SIGN_IN_FLOW_PREFIX}${flowId}`]: record });
  const url = `${chrome.runtime.getURL("confirm.html")}?kind=sign-in&flow=${flowId}`;
  const bounds = await consentWindowBounds(660, 560);
  // Closing the window ends the flow: a claim the community holds is
  // cancelled and K_a forgotten.
  openConsentWindow({
    url,
    bounds,
    deny: () => void endSignInFlow(flowId),
    tag: "[pnm sign-in]",
    what: "sign-in window",
  });
}

// ─── A step-up handed to the person by a trigger link (VTI-LNK-125 – 131) ───
//
// The person opened a `step-up` link: pasted into the popup, or clicked on a
// page. The offscreen document reads the step-up from the community and checks
// it (`step-up-flows.ts`); the approver prompt shows the operation the
// community returned and the identity from the wallet's own records; on
// approval the approver signs, and the person's agent sends the answer as the
// subject straight to the community. The party that made the link never sees
// any of it. Nothing of the link is logged.

async function stepUpFlowOp(
  op: OffscreenStepUpFlowOp,
): Promise<OffscreenStepUpFlowResponse> {
  await ensureOffscreenDocument();
  const reply = (await chrome.runtime.sendMessage({
    target: OFFSCREEN_TARGET,
    type: OFFSCREEN_STEP_UP_FLOW,
    ...op,
  })) as OffscreenStepUpFlowResponse | undefined;
  return reply ?? { ok: false, error: "the offscreen document did not answer" };
}

/** The words the person is shown for a reason the flow stopped with: only the
 *  outcome's message (VTI-LNK-021). */
function stepUpReasonMessage(reason: Parameters<typeof outcomeOf>[0]): string {
  return triggerLinkMessage(outcomeOf(reason)) ?? "This code can't be used.";
}

/** Ask the person which of the wallet's identities at a community reads a
 *  step-up (VTI-LNK-129). Resolves to the chosen vault entry's id, held to the
 *  identities offered, or `null` when the person cancelled or closed the
 *  window. */
async function requestStepUpIdentityChoice(view: StepUpIdentityChoiceView): Promise<string | null> {
  const consentId = crypto.randomUUID();
  const key = `${STEP_UP_IDENTITY_CHOICE_PREFIX}${consentId}`;
  await chrome.storage.session.set({ [key]: view });
  const url = `${chrome.runtime.getURL("confirm.html")}?cid=${consentId}&kind=step-up-identity`;
  const bounds = await consentWindowBounds(560);
  return new Promise((resolve) => {
    let settled = false;
    const settle = (entryId: string | null) => {
      if (settled) return;
      settled = true;
      pendingConsents.delete(consentId);
      void chrome.storage.session.remove(key);
      resolve(entryId);
    };
    pendingConsents.set(consentId, (approved, _remember, _prf, selected) => {
      const offered = view.identities.some((i) => i.entryId === selected);
      settle(approved && typeof selected === "string" && offered ? selected : null);
    });
    openConsentWindow({
      url,
      bounds,
      deny: () => settle(null),
      tag: "[pnm step-up]",
      what: "step-up identity window",
    });
  });
}

async function runStepUpLink(link: string): Promise<RuntimeStepUpLinkResponse> {
  const parsed = parseTriggerLink(link, { now: Math.floor(Date.now() / 1000) });
  if (!parsed.ok) return { ok: false, error: stepUpReasonMessage(parsed.reason) };
  if (parsed.link.flow?.spec.name !== "step-up") return { ok: false, error: "This is not a step-up code." };
  const active = await readActiveConnection();
  if (!active.ok) return { ok: false, error: active.error };

  const readAs = (entryId?: string) =>
    stepUpFlowOp({
      op: "read",
      link,
      vtaDid: active.conn.vtaDid,
      ...(active.conn.restBaseUrl ? { restBaseUrl: active.conn.restBaseUrl } : {}),
      ...(entryId !== undefined ? { entryId } : {}),
    });
  let read = await readAs();
  if (!read.ok) return { ok: false, error: read.error };
  let shown = read.result as StepUpReadResult;
  // VTI-LNK-129: more than one identity there, so nothing was sent; the
  // person chooses which one reads the step-up. The read goes once, as that
  // identity — a refusal is never retried as another.
  if (shown.ok === "choose") {
    const entryId = await requestStepUpIdentityChoice({ vtcDid: shown.vtcDid, identities: shown.identities });
    if (entryId === null) return { ok: true, result: { outcome: "declined" } };
    read = await readAs(entryId);
    if (!read.ok) return { ok: false, error: read.error };
    shown = read.result as StepUpReadResult;
  }
  if (shown.ok === "choose") return { ok: false, error: stepUpReasonMessage("not-in-records") };
  if (!shown.ok) {
    console.warn("[pnm step-up] read refused", { reason: shown.reason });
    return { ok: false, error: stepUpReasonMessage(shown.reason) };
  }
  const v = shown.view;
  const end = () => stepUpFlowOp({ op: "end", flowId: v.flowId });

  // Every check `approveStepUp` makes, before the person sees anything: an
  // approver for this community, offered by the request, and `boundTo` the
  // digest of the operation shown. The offscreen makes them again by the key.
  const params = { audience: v.vtcDid, request: v.request, operation: v.operation };
  const check = await stepUpApproverOp({ op: "check-step-up", params });
  if (!check.ok) {
    await end();
    return { ok: false, error: check.error };
  }
  const consent = await requestApproverConsent({
    kind: "stepUp",
    origin: v.portalOrigin,
    audience: v.vtcDid,
    approverDid: String(check.result.approverDid),
    subject: v.request.subject,
    reason: typeof v.request.reason === "string" ? v.request.reason : "",
    operation: v.operation,
    challenge: v.request.challenge,
    boundTo: String(check.result.boundTo),
    via: { kind: "link", identityLabel: v.identityLabel },
  });
  if (!consent.approved) {
    await end();
    return { ok: true, result: { outcome: "declined" } };
  }
  const signed = await stepUpApproverOp({
    op: "sign-step-up",
    params,
    prfOutputB64u: consent.prfOutputB64u!,
  });
  if (!signed.ok) {
    await end();
    return { ok: false, error: signed.error };
  }
  const answered = await stepUpFlowOp({
    op: "answer",
    flowId: v.flowId,
    statement: signed.result.statement as Record<string, unknown>,
  });
  if (!answered.ok) return { ok: false, error: answered.error };
  const result = answered.result as StepUpAnswerResult;
  if (!result.ok) {
    console.warn("[pnm step-up] answer refused", { reason: result.reason, code: result.code });
    return {
      ok: false,
      error:
        result.reason === "refused"
          ? "The community did not accept the approval. Ask for the step-up again."
          : stepUpReasonMessage(result.reason),
    };
  }
  return { ok: true, result: { outcome: "approved" } };
}

/** A step-up link clicked on a page has no window to answer into; its outcome
 *  is a notice. */
function notifyStepUpOutcome(res: RuntimeStepUpLinkResponse): void {
  if (res.ok && res.result.outcome === "opened") return;
  const declined = res.ok && res.result.outcome === "declined";
  const message = res.ok
    ? declined
      ? "You declined. Nothing was approved."
      : "Approved. The same request can now be sent again."
    : res.error;
  chrome.notifications.create(
    {
      type: "basic",
      iconUrl: chrome.runtime.getURL("icon-128.png"),
      title: res.ok && !declined ? "Step-up approved" : "Step-up not approved",
      message,
      priority: 2,
    },
    () => void chrome.runtime.lastError,
  );
}

/**
 * The number the portal shows for a request (C11), from the content script on
 * the page the code was clicked on. It goes to the flow whose link carries
 * that request id and whose click came from this same attested origin — a
 * number from any other page, or for a request no flow holds, is dropped. The
 * flow decides whether it still wants it.
 */
async function handleTriggerLinkNumber(msg: RuntimeTriggerLinkNumberRequest): Promise<void> {
  if (typeof msg.requestId !== "string" || typeof msg.matchNumber !== "string") return;
  if (!/^[0-9]{2}$/.test(msg.matchNumber)) return;
  const all = await chrome.storage.session.get(null);
  for (const [key, value] of Object.entries(all)) {
    if (!key.startsWith(SIGN_IN_FLOW_PREFIX)) continue;
    const record = value as SignInFlowRecord;
    // A pasted code was shown on no page.
    if (record.pasted || record.origin === undefined || record.origin !== msg.origin) continue;
    // Expiry is the flow's to judge; only the id is read here.
    const parsed = parseTriggerLink(record.link, { now: 0 });
    if (!parsed.ok || parsed.link.id !== msg.requestId) continue;
    await ensureOffscreenDocument();
    await chrome.runtime.sendMessage({
      target: OFFSCREEN_TARGET,
      type: OFFSCREEN_SIGN_IN_PAGE_NUMBER,
      flowId: key.slice(SIGN_IN_FLOW_PREFIX.length),
      matchNumber: msg.matchNumber,
    } satisfies OffscreenSignInPageNumberRequest);
  }
}

async function endSignInFlow(flowId: string): Promise<void> {
  const key = `${SIGN_IN_FLOW_PREFIX}${flowId}`;
  const had = (await chrome.storage.session.get(key))[key] !== undefined;
  await chrome.storage.session.remove(key);
  if (!had) return;
  try {
    await ensureOffscreenDocument();
    await chrome.runtime.sendMessage({
      target: OFFSCREEN_TARGET,
      type: OFFSCREEN_SIGN_IN_STEP,
      flowId,
      vtaDid: "",
      step: "cancel",
    } satisfies OffscreenSignInStepRequest);
  } catch {
    // The offscreen document is gone, and K_a with it.
  }
}

// ─── A key authorization approved like a sign-in ───
//
// `signTrustTask` with `asDid` for an `auth/signing-key/authorize` document
// (`key-authorization-flows.ts`). The page's document stays here and goes to
// the flow at `prepare`; the window drives the UV steps and never sees the
// signed authorization, which goes back only to the page that asked. Closing
// the window is a denial.

const KEY_AUTHORIZATION_FLOW_PREFIX = "key-authorization-flow:";

interface KeyAuthorizationFlowRecord {
  origin: string;
  asDid: string;
  envelope: Record<string, unknown>;
}

/** The page waiting on each key authorization, by flow id. */
const keyAuthorizationWaiters = new Map<string, (res: RuntimeSignTrustTaskResponse) => void>();

async function handleSignKeyAuthorization(
  origin: string,
  asDid: string,
  envelope: Record<string, unknown>,
): Promise<RuntimeSignTrustTaskResponse> {
  const flowId = crypto.randomUUID();
  const key = `${KEY_AUTHORIZATION_FLOW_PREFIX}${flowId}`;
  await chrome.storage.session.set({ [key]: { origin, asDid, envelope } satisfies KeyAuthorizationFlowRecord });
  const url = `${chrome.runtime.getURL("confirm.html")}?kind=key-authorization&flow=${flowId}`;
  const bounds = await consentWindowBounds(660, 560);
  return new Promise((resolve) => {
    let settled = false;
    const settle = (res: RuntimeSignTrustTaskResponse) => {
      if (settled) return;
      settled = true;
      keyAuthorizationWaiters.delete(flowId);
      void endKeyAuthorizationFlow(flowId);
      resolve(res);
    };
    keyAuthorizationWaiters.set(flowId, settle);
    openConsentWindow({
      url,
      bounds,
      deny: () => settle({ ok: false, error: "user denied signing" }),
      tag: "[pnm key-authorization]",
      what: "key authorization window",
    });
  });
}

async function endKeyAuthorizationFlow(flowId: string): Promise<void> {
  const key = `${KEY_AUTHORIZATION_FLOW_PREFIX}${flowId}`;
  const had = (await chrome.storage.session.get(key))[key] !== undefined;
  await chrome.storage.session.remove(key);
  if (!had) return;
  try {
    await ensureOffscreenDocument();
    await chrome.runtime.sendMessage({
      target: OFFSCREEN_TARGET,
      type: OFFSCREEN_KEY_AUTHORIZATION_STEP,
      flowId,
      vtaDid: "",
      step: "cancel",
    } satisfies OffscreenKeyAuthorizationStepRequest);
  } catch {
    // The offscreen document is gone, and the flow with it.
  }
}

async function handleKeyAuthorizationStep(
  msg: RuntimeSignInStepRequest,
  record: KeyAuthorizationFlowRecord,
): Promise<RuntimeSignInStepResponse> {
  const settle = keyAuthorizationWaiters.get(msg.flowId);
  if (!settle) {
    // The page is no longer waiting (the worker restarted): nothing to sign for.
    await endKeyAuthorizationFlow(msg.flowId);
    return {
      ok: true,
      result: {
        kind: "failed",
        code: "sign-in/out-of-order",
        message: "This request has ended. Ask the website to authorize the key again.",
      },
    };
  }
  // The agent the console's site signed in through, which holds `asDid`.
  const active = await siteConnection(record.origin);
  if (!active.ok) return { ok: false, error: active.error };
  await ensureOffscreenDocument();
  const { type: _type, flowId, ...step } = msg;
  const res = (await chrome.runtime.sendMessage({
    ...step,
    target: OFFSCREEN_TARGET,
    type: OFFSCREEN_KEY_AUTHORIZATION_STEP,
    flowId,
    vtaDid: active.conn.vtaDid,
    ...(active.conn.restBaseUrl ? { restBaseUrl: active.conn.restBaseUrl } : {}),
    ...(msg.step === "prepare" ? { request: record } : {}),
  } as OffscreenKeyAuthorizationStepRequest)) as OffscreenKeyAuthorizationStepResponse | undefined;
  if (!res) return { ok: false, error: "the offscreen document did not answer" };
  if (!res.ok) return res;
  const { result, signedEnvelope } = res;
  if (signedEnvelope) {
    settle({ ok: true, result: { signedEnvelope, holderDid: record.asDid } });
  } else if (result.kind === "done") {
    settle({ ok: false, error: "user denied signing" });
  } else if (result.kind === "failed") {
    console.warn("[pnm key-authorization] step failed", { step: msg.step, code: result.code });
    settle({ ok: false, error: result.message });
  }
  return { ok: true, result };
}

// ─── An approval's user verification (VTI-KEY-089, item 7a) ───
//
// The offscreen document asks for the sign-in window when the member's agent
// will sign an approval as a held identity only on the person's user
// verification of exactly that document (`approval-uv-flows.ts`). The document
// and the flow stay in the offscreen document; this opens the window, relays
// its steps, and turns a closed window into a cancel. The record names nothing
// but the flow.

const APPROVAL_UV_FLOW_PREFIX = "approval-uv-flow:";

async function handleApprovalUvOpen(req: RuntimeApprovalUvOpenRequest): Promise<RuntimeApprovalUvOpenResponse> {
  if (typeof req.flowId !== "string" || req.flowId === "") return { ok: false, error: "no flow" };
  const key = `${APPROVAL_UV_FLOW_PREFIX}${req.flowId}`;
  await chrome.storage.session.set({ [key]: { at: Date.now() } });
  const url = `${chrome.runtime.getURL("confirm.html")}?kind=approval-uv&flow=${encodeURIComponent(req.flowId)}`;
  const bounds = await consentWindowBounds(620, 560);
  openConsentWindow({
    url,
    bounds,
    // Closed, or never opened: a cancel. A flow already finished ignores it.
    deny: () => void endApprovalUvFlow(req.flowId),
    tag: "[pnm approval-uv]",
    what: "approval window",
  });
  return { ok: true };
}

async function endApprovalUvFlow(flowId: string): Promise<void> {
  const key = `${APPROVAL_UV_FLOW_PREFIX}${flowId}`;
  await chrome.storage.session.remove(key);
  try {
    await ensureOffscreenDocument();
    await chrome.runtime.sendMessage({
      target: OFFSCREEN_TARGET,
      type: OFFSCREEN_APPROVAL_UV_STEP,
      flowId,
      step: "cancel",
    } satisfies OffscreenApprovalUvStepRequest);
  } catch {
    // The offscreen document is gone, and the flow with it.
  }
}

async function handleApprovalUvStep(msg: RuntimeSignInStepRequest): Promise<RuntimeSignInStepResponse> {
  await ensureOffscreenDocument();
  const { type: _type, flowId, ...step } = msg;
  const res = (await chrome.runtime.sendMessage({
    ...step,
    target: OFFSCREEN_TARGET,
    type: OFFSCREEN_APPROVAL_UV_STEP,
    flowId,
  } as OffscreenApprovalUvStepRequest)) as OffscreenApprovalUvStepResponse | undefined;
  if (!res) return { ok: false, error: "the offscreen document did not answer" };
  if (res.ok && (res.result.kind === "done" || res.result.kind === "failed")) {
    await chrome.storage.session.remove(`${APPROVAL_UV_FLOW_PREFIX}${flowId}`);
  }
  return res;
}

/** Relay the options page's sign-in approval settings to the offscreen
 *  document, with every agent this wallet is onboarded to from the worker's
 *  own record: the page names an agent, never where to reach it. */
async function handleUvSettings(msg: RuntimeUvSettingsRequest): Promise<RuntimeUvSettingsResponse> {
  const agents = await readConnectionsRaw();
  await ensureOffscreenDocument();
  const { type: _type, ...op } = msg;
  const res = (await chrome.runtime.sendMessage({
    ...op,
    target: OFFSCREEN_TARGET,
    type: OFFSCREEN_UV_SETTINGS,
    agents,
  } as OffscreenUvSettingsRequest)) as RuntimeUvSettingsResponse | undefined;
  return res ?? { ok: false, error: "The wallet's background document didn't answer." };
}

async function handleSignInStep(msg: RuntimeSignInStepRequest): Promise<RuntimeSignInStepResponse> {
  const key = `${SIGN_IN_FLOW_PREFIX}${msg.flowId}`;
  const record = (await chrome.storage.session.get(key))[key] as SignInFlowRecord | undefined;
  if (!record) {
    const kaKey = `${KEY_AUTHORIZATION_FLOW_PREFIX}${msg.flowId}`;
    const ka = (await chrome.storage.session.get(kaKey))[kaKey] as KeyAuthorizationFlowRecord | undefined;
    if (ka) return handleKeyAuthorizationStep(msg, ka);
    const auKey = `${APPROVAL_UV_FLOW_PREFIX}${msg.flowId}`;
    if ((await chrome.storage.session.get(auKey))[auKey] !== undefined) return handleApprovalUvStep(msg);
    return {
      ok: true,
      result: { kind: "failed", code: "sign-in/out-of-order", message: "Refresh the code on the website and try again." },
    };
  }
  const active = await readActiveConnection();
  if (!active.ok) return { ok: false, error: active.error };
  await ensureOffscreenDocument();
  const { type: _type, flowId, ...step } = msg;
  const forward = {
    ...step,
    target: OFFSCREEN_TARGET,
    type: OFFSCREEN_SIGN_IN_STEP,
    flowId,
    vtaDid: active.conn.vtaDid,
    ...(active.conn.restBaseUrl ? { restBaseUrl: active.conn.restBaseUrl } : {}),
    // From the worker's own record, on the first step only — with what the
    // page's origin is pinned to, so the flow can show a changed pairing (M5).
    ...(msg.step === "prepare"
      ? {
          link: record.link,
          ...(record.pasted
            ? { pasted: true as const }
            : { origin: record.origin, ...(await signInPinnedDid(record.origin)) }),
          ...(record.intent ? { intent: record.intent } : {}),
          // Every onboarded agent, so an identity any of them holds is offered
          // without switching the active one. Where each is reached comes
          // from this record, never from the window.
          agents: await readConnectionsRaw(),
        }
      : {}),
  } as OffscreenSignInStepRequest;
  const res = (await chrome.runtime.sendMessage(forward)) as RuntimeSignInStepResponse;
  // Every refusal reads the same to the member; this is where whoever has to
  // find out why can look. Stage, party and stable code only — never the
  // link, the origin, a key or a message body (VTI-LNK-073).
  if (res?.ok && res.result.kind === "failed") {
    console.warn("[pnm sign-in] step failed", failureLogFields(msg.step, res.result));
  }
  if (res.ok && res.result.kind === "done" && res.result.decision === "approve") {
    await pinSignInOrigin(record, res.result.agentDid);
  }
  if (res.ok && (res.result.kind === "done" || res.result.kind === "refused" ||
      res.result.kind === "not-member" ||
      res.result.kind === "join-elsewhere" ||
      res.result.kind === "join-pending")) {
    await chrome.storage.session.remove(key);
  }
  return res;
}

/** The relying party a sign-in flow's page origin is pinned to, for `prepare`;
 *  nothing when the click carried no origin or the origin has no pin. */
async function signInPinnedDid(origin: string | undefined): Promise<{ pinnedDid?: string }> {
  if (!origin) return {};
  const pin = await readOriginPin(origin);
  return pin ? { pinnedDid: pin.rpDid } : {};
}

/**
 * An approved trigger-link sign-in pins the page's origin to the community it
 * signed in to, as the page-bridge logins pin theirs on approval (`origin-pin.ts`,
 * M5). The pin is what the page's later `signTrustTask` is bound to
 * (`pageSignBindingRefusal`): without it, a console that signed its operator in
 * this way could never enrol a signing key, since nothing but a login seeds a
 * pin (#377).
 *
 * The pairing is the one the flow verified: `record.origin` is the browser's
 * word for where the click came from, the flow refused unless that is the
 * portal the community's own DID document names (VTI-LNK-105), and the link's
 * `from` is the community it signed in to. Parsed with `now: 0`, as
 * `handleTriggerLinkNumber` does — the flow has already judged expiry, and a
 * link that lapsed while the person approved still names the community.
 */
async function pinSignInOrigin(record: SignInFlowRecord, agentDid: string | undefined): Promise<void> {
  // A pasted code signed in no page, so there is no origin to pin.
  if (record.pasted || !record.origin) return;
  const parsed = parseTriggerLink(record.link, { now: 0 });
  if (!parsed.ok) return;
  // The agent the flow signed through, which may not be the active one
  // (#488) — held to the agents this wallet is onboarded to, else the active.
  const agent = (agentDid ? await readConnectionRaw(agentDid) : null) ?? (await readActiveConnectionRaw());
  if (!agent) return;
  await pinOrigin(record.origin, parsed.link.from.value, agent.vtaDid);
}


chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  // Defence-in-depth: only accept messages from this extension's
  // own scripts (content scripts, offscreen document, popup,
  // confirm pages). MV3 isolation already prevents external
  // pages from calling `chrome.runtime.sendMessage(extensionId,
  // ...)` without a matching `externally_connectable` manifest
  // entry, but the explicit `sender.id` check is the belt to
  // the manifest's braces — and it surfaces a useful warn in
  // logs if a misconfigured external connection ever sneaks in.
  //
  // Closes M4 from the May 2026 security review.
  if (sender.id !== chrome.runtime.id) {
    // eslint-disable-next-line no-console
    console.warn(
      `[background] rejecting message from foreign sender id=${sender.id} url=${sender.url}`,
    );
    sendResponse({ ok: false, error: "foreign sender rejected" });
    return false;
  }

  // Messages addressed to the offscreen document are not ours — let its
  // listener claim the channel and respond.
  if ((message as { target?: string })?.target === OFFSCREEN_TARGET) return false;

  // ── Who may send what: deny by default ─────────────────────────────────
  //
  // `sender.id` above admits every content script, because each carries this
  // extension's id. Code running in one — a compromised renderer on any site
  // the wallet is registered on, which `content.ts` names as a threat to
  // survive — could otherwise send any internal type: release a vault secret,
  // raise an approver prompt with words it chose and collect the passkey output,
  // forge a wallet event, or settle a consent. So a sender that is not an
  // extension page may send only the page-facing types (the content-script
  // relay's whole table), and the messages one particular context sends are
  // taken only from that context.
  const senderType = (message as { type?: string })?.type;
  const senderRefusal = internalSenderRefusal(senderType, sender);
  if (senderRefusal) {
    // eslint-disable-next-line no-console
    console.warn(`[background] ${senderRefusal}`);
    sendResponse({ ok: false, error: senderRefusal });
    return false;
  }

  // ── Origin provenance ──────────────────────────────────────────────────
  //
  // Every origin decision below — `isOriginTrusted`, `trustOrigin`,
  // `checkOriginPin`, `pinOrigin`, and what the consent prompt displays — used
  // to read `req.origin`, a field the *content script placed in the message
  // body*. The `sender.id` check above proves the message came from this
  // extension; it says nothing about which page it came from. Every content
  // script (the manifest injects into `<all_urls>`), the popup, the options
  // page, the confirm window and the offscreen document all pass it.
  //
  // So the body's `origin` was a claim, and `isOriginTrusted` honoured claims:
  // asserting `origin: "https://bank.example"` was enough to be handed a silent
  // bypass for a site the user had previously ticked "remember" on.
  //
  // `sender.origin` is supplied by the browser and cannot be forged by page
  // content. Take it, and overwrite whatever the body claimed — a page-facing
  // message with no tab behind it is an extension context impersonating a page
  // relay, and there is no legitimate caller for that.
  const msgType = (message as { type?: string })?.type;
  // A trigger-link activation carries the origin the content script read at
  // the click (VTI-LNK-056). It must be the page the browser says the message
  // came from — a page that navigated in between gets nothing — and from here
  // on only the browser's value is used.
  if (msgType === RUNTIME_TRIGGER_LINK) {
    const attested = attestedOrigin(sender);
    if (!attested || isExtensionPageSender(sender) || (message as { origin?: unknown }).origin !== attested) {
      return false;
    }
  }
  if (msgType && PAGE_FACING_TYPES.has(msgType)) {
    const attested = attestedOrigin(sender);
    if (!attested) {
      // eslint-disable-next-line no-console
      console.warn(
        `[background] rejecting page-facing ${msgType} with no browser-attested origin`,
      );
      sendResponse({ ok: false, error: "no attested origin", code: "originNotPermitted" });
      return false;
    }
    (message as { origin?: string }).origin = attested;
    // A grant the user revoked unregisters the provider, but a copy already
    // injected keeps running in every open tab of that site until it reloads.
    // So the grant is checked here, per call, not trusted from registration.
    if (!isExtensionPageSender(sender)) {
      void hasOriginPermission(attested).then(
        (granted) => {
          if (!granted) {
            sendResponse({
              ok: false,
              error: `${attested} is no longer connected to this wallet`,
              code: "originNotPermitted",
            });
            return;
          }
          // A route that answered synchronously, or not at all, returns false;
          // close the channel for it (a second sendResponse is ignored).
          if (!routeRuntimeMessage(message, sender, sendResponse, msgType)) sendResponse(undefined);
        },
        () => sendResponse({ ok: false, error: "permission check failed", code: "originNotPermitted" }),
      );
      return true;
    }
  }

  return routeRuntimeMessage(message, sender, sendResponse, msgType);
});

/** Every runtime message past the sender and origin checks above. Returns
 *  `true` when it will answer asynchronously, as a listener does. */
function routeRuntimeMessage(
  message: unknown,
  sender: chrome.runtime.MessageSender,
  sendResponse: (response?: unknown) => void,
  msgType: string | undefined,
): boolean {

  if (msgType === RUNTIME_TRIGGER_LINK_NUMBER) {
    // `origin` was overwritten above with the browser-attested one. Fire and
    // forget, like the click: nothing goes back to the page.
    if (isExtensionPageSender(sender)) return false;
    void handleTriggerLinkNumber(message as RuntimeTriggerLinkNumberRequest).catch(() => undefined);
    return false;
  }

  if (msgType === RUNTIME_TRIGGER_LINK) {
    // Fire-and-forget: the page must not learn what the wallet decided.
    void handleTriggerLink(message as RuntimeTriggerLinkRequest, sender.tab?.id).catch(() => undefined);
    return false;
  }

  if (msgType === RUNTIME_WALLET_READY) {
    void readActiveConnectionRaw()
      .then((conn) => sendResponse({ ok: true, result: { ready: conn !== null } }))
      .catch(() => sendResponse({ ok: true, result: { ready: false } }));
    return true; // async sendResponse
  }

  if (msgType === RUNTIME_SIGN_IN_STEP) {
    // Only the sign-in window drives a flow; a content script naming a flow id
    // it guessed is not that window.
    if (!isExtensionPageSender(sender)) {
      sendResponse({ ok: false, error: "sign-in steps come from the wallet's own window" });
      return false;
    }
    handleSignInStep(message as RuntimeSignInStepRequest)
      .then(sendResponse)
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true; // async sendResponse
  }

  if (msgType === RUNTIME_UV_SETTINGS) {
    // The options page only: a PIN crosses this, and a content script naming
    // an agent is not the person at their settings.
    if (!isExtensionPageSender(sender)) {
      sendResponse({ ok: false, error: "sign-in approval settings are the wallet's own" } satisfies RuntimeUvSettingsResponse);
      return false;
    }
    handleUvSettings(message as RuntimeUvSettingsRequest)
      .then(sendResponse)
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) } satisfies RuntimeUvSettingsResponse),
      );
    return true; // async sendResponse
  }

  if (msgType === RUNTIME_DIRECTORY_PAGE) {
    const req = message as RuntimeDirectoryPageRequest;
    // `origin` was overwritten above with the browser-attested one.
    directoryPageGates
      .handle(req.origin, req.params)
      .then(sendResponse)
      .catch((e: unknown) => sendResponse(pageFailure(e)));
    return true; // async sendResponse
  }

  if (msgType === RUNTIME_NOTIFICATIONS_PAGE) {
    const req = message as RuntimeNotificationsPageRequest;
    // `origin` was overwritten above with the browser-attested one.
    notificationsPageGates
      .handle(req.origin, req.params)
      .then(sendResponse)
      .catch((e: unknown) => sendResponse(pageFailure(e)));
    return true; // async sendResponse
  }

  if (msgType === RUNTIME_PAYMENTS_PAGE) {
    const req = message as RuntimePaymentsPageRequest;
    // `origin` was overwritten above with the browser-attested one.
    paymentsPageGates
      .handle(req.origin, req.params)
      .then(sendResponse)
      .catch((e: unknown) => sendResponse(pageFailure(e)));
    return true; // async sendResponse
  }

  if (msgType === RUNTIME_GIT_PAGE) {
    const req = message as RuntimeGitPageRequest;
    // `origin` was overwritten above with the browser-attested one.
    gitPageGates
      .handle(req.origin, req.params)
      .then(sendResponse)
      .catch((e: unknown) => sendResponse(pageFailure(e)));
    return true; // async sendResponse
  }

  if (msgType === RUNTIME_ELECTIONS_PAGE) {
    const req = message as RuntimeElectionsPageRequest;
    // `origin` was overwritten above with the browser-attested one.
    electionsPageGates
      .handle(req.origin, req.params)
      .then(sendResponse)
      .catch((e: unknown) => sendResponse(pageFailure(e)));
    return true; // async sendResponse
  }

  if (msgType === RUNTIME_ROOMS_PAGE) {
    const req = message as RuntimeRoomsPageRequest;
    // `origin` was overwritten above with the browser-attested one.
    roomPageGates
      .handle(req.origin, req.params, pageSessionOf(sender))
      .then(sendResponse)
      .catch((e: unknown) => sendResponse(pageFailure(e)));
    return true; // async sendResponse
  }

  if ((message as { type?: string })?.type === RUNTIME_API_GET) {
    handleApiGet(message as RuntimeApiGetRequest)
      .then(sendResponse)
      .catch((e: unknown) => sendResponse(pageFailure(e)));
    return true; // async sendResponse
  }

  if ((message as { type?: string })?.type === RUNTIME_API_POST) {
    handleApiPost(message as RuntimeApiPostRequest)
      .then(sendResponse)
      .catch((e: unknown) => sendResponse(pageFailure(e)));
    return true; // async sendResponse
  }

  if ((message as { type?: string })?.type === RUNTIME_MEDIATOR_STATUS) {
    handleMediatorStatus()
      .then(sendResponse)
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true; // async sendResponse
  }

  if ((message as { type?: string })?.type === RUNTIME_RUN_DIAGNOSTICS) {
    handleRunDiagnostics(message as RuntimeRunDiagnosticsRequest)
      .then(sendResponse)
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true; // async sendResponse
  }

  if ((message as { type?: string })?.type === RUNTIME_TRANSPORT_HEALTH) {
    handleTransportHealth()
      .then(sendResponse)
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true; // async sendResponse
  }

  // The offscreen inbound listener can't reach `chrome.tabs`, so it asks us to
  // broadcast a wallet event to pages (e.g. `consentgranted`). Fire-and-forget.
  if ((message as { type?: string })?.type === RUNTIME_EMIT_WALLET_EVENT) {
    const m = message as { event: WalletEventKind; detail?: Record<string, unknown> };
    // A grant landed for a payload the approver signed off. Arm its one exempt
    // replay before the page is told, so the re-submit this event triggers does
    // not race the ledger. Only the offscreen inbound path emits this, and only
    // for a notice it accepted from an enrolled VTA.
    if (m.event === "consentgranted") {
      // Told only to the origins that proposed this payload; a grant nobody's
      // page asked for (one from the console) is told to no page.
      const digest = m.detail?.payloadDigest;
      const origins =
        typeof digest === "string" && digest ? consentReplays.recordGranted(digest) : [];
      if (origins.length > 0) void broadcastWalletEvent(m.event, m.detail, origins);
      return false;
    }
    void broadcastWalletEvent(m.event, m.detail);
    return false;
  }

  // The offscreen document cannot reach `chrome.notifications`, so it asks us.
  // Extension pages only: a content script carries this extension's id too,
  // and a page must not be able to raise a notice in the wallet's name.
  if ((message as { type?: string })?.type === RUNTIME_NOTIFY) {
    if (!isExtensionPageSender(sender)) return false;
    const m = message as RuntimeNotifyRequest;
    chrome.notifications.create(
      {
        type: "basic",
        iconUrl: chrome.runtime.getURL("icon-128.png"),
        title: String(m.title),
        message: String(m.message),
        priority: 2,
      },
      () => void chrome.runtime.lastError,
    );
    return false;
  }

  if ((message as { type?: string })?.type === RUNTIME_ONBOARD_PREPARE) {
    handleOnboardPrepare(message as RuntimeOnboardPrepareRequest)
      .then(sendResponse)
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true; // async sendResponse
  }

  if ((message as { type?: string })?.type === RUNTIME_ONBOARD_CONTEXTS) {
    handleOnboardContexts()
      .then(sendResponse)
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true; // async sendResponse
  }

  if ((message as { type?: string })?.type === RUNTIME_ONBOARD_CONNECT) {
    handleOnboardConnect(message as RuntimeOnboardConnectRequest)
      .then(sendResponse)
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true; // async sendResponse
  }

  if ((message as { type?: string })?.type === RUNTIME_HOLDER_STATE) {
    handleHolderState()
      .then(sendResponse)
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true; // async sendResponse
  }

  if ((message as { type?: string })?.type === RUNTIME_UNLOCK_PRF) {
    handleUnlockPrf(message as RuntimeUnlockPrfRequest)
      .then(sendResponse)
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true; // async sendResponse
  }

  if ((message as { type?: string })?.type === RUNTIME_UNLOCK_APPROVER) {
    handleUnlockApprover(message as RuntimeUnlockApproverRequest)
      .then(sendResponse)
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true; // async sendResponse
  }

  if ((message as { type?: string })?.type === RUNTIME_REFRESH_VTA_TRANSPORTS) {
    handleRefreshVtaTransports(message as RuntimeRefreshVtaTransportsRequest)
      .then(sendResponse)
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true; // async sendResponse
  }

  if ((message as { type?: string })?.type === RUNTIME_FORGET_HOLDER_RECORD) {
    handleForgetHolderRecord(message as RuntimeForgetHolderRecordRequest)
      .then(sendResponse)
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true; // async sendResponse
  }

  if ((message as { type?: string })?.type === RUNTIME_RESTART_INBOX) {
    startInboundListener()
      .then(() => sendResponse({ ok: true }))
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true; // async sendResponse
  }

  if ((message as { type?: string })?.type === RUNTIME_WALLET_LOCK_STATE) {
    handleWalletLockState(message as RuntimeWalletLockStateRequest)
      .then(sendResponse)
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true; // async sendResponse
  }

  if ((message as { type?: string })?.type === RUNTIME_LIST_CONTEXTS) {
    handleListContexts()
      .then(sendResponse)
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true; // async sendResponse
  }

  if ((message as { type?: string })?.type === RUNTIME_LIST_DIDS) {
    handleListDids(message as RuntimeListDidsRequest)
      .then(sendResponse)
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true; // async sendResponse
  }

  if ((message as { type?: string })?.type === RUNTIME_CREATE_CONTEXT) {
    handleCreateContext(message as RuntimeCreateContextRequest)
      .then(sendResponse)
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true; // async sendResponse
  }

  if ((message as { type?: string })?.type === RUNTIME_DERIVE_SIGNING_KEY_ID) {
    handleDeriveSigningKeyId(message as RuntimeDeriveSigningKeyIdRequest)
      .then(sendResponse)
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true; // async sendResponse
  }

  if ((message as { type?: string })?.type === RUNTIME_TASK_CONSENT) {
    const m = message as { request: TaskConsentRequestPayload; approver?: boolean };
    requestTaskConsent(m.request, m.approver === true)
      .then(sendResponse)
      .catch(() => sendResponse({ approved: false }));
    return true; // async sendResponse
  }

  if ((message as { type?: string })?.type === RUNTIME_APPROVAL_UV_OPEN) {
    handleApprovalUvOpen(message as RuntimeApprovalUvOpenRequest)
      .then(sendResponse)
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) } satisfies RuntimeApprovalUvOpenResponse),
      );
    return true; // async sendResponse
  }

  if ((message as { type?: string })?.type === RUNTIME_STEP_UP_CONSENT) {
    handleStepUpConsent(message as RuntimeStepUpConsentRequest)
      .then(sendResponse)
      // Any failure to raise or resolve the prompt is a denial — silence is
      // not agreement, here as everywhere else in this file.
      .catch(() => sendResponse({ approved: false } satisfies RuntimeStepUpConsentResponse));
    return true; // async sendResponse
  }

  if ((message as { type?: string })?.type === RUNTIME_DISCLOSURE_STEP_UP_CONSENT) {
    handleDisclosureStepUpConsent(message as RuntimeDisclosureStepUpConsentRequest)
      .then(sendResponse)
      // A denial, for the same reason as every other prompt here: silence is
      // not agreement — least of all on the surface deciding whether a card
      // number leaves.
      .catch(() =>
        sendResponse({ approved: false } satisfies RuntimeDisclosureStepUpConsentResponse),
      );
    return true; // async sendResponse
  }

  if ((message as { type?: string })?.type === RUNTIME_MEDIATOR) {
    // The same gate as the manager relay below, for the same reason: this does
    // not prompt, so the sender check is the whole boundary. Which mediator the
    // op may reach is decided in the offscreen document, which alone knows what
    // sessions the wallet holds.
    if (!isExtensionPageSender(sender)) {
      // eslint-disable-next-line no-console
      console.warn(`[background] rejecting ${RUNTIME_MEDIATOR} from non-extension sender url=${sender.url}`);
      sendResponse({ ok: false, error: "mediator surface is not page-reachable" });
      return false;
    }
    void (async () => {
      await ensureOffscreenDocument();
      return (await chrome.runtime.sendMessage({
        target: OFFSCREEN_TARGET,
        type: OFFSCREEN_MEDIATOR,
        op: (message as RuntimeMediatorRequest).op,
      })) as RuntimeMediatorResponse;
    })()
      .then(sendResponse)
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true; // async sendResponse
  }

  if ((message as { type?: string })?.type === RUNTIME_NOTIFIED_ELECTION) {
    // Console only: the wallet's own notifications view. A portal reaches its
    // community's elections, notified ones included, through
    // `window.vtaWallet.elections`, whose gates hold it to that community.
    if (!isExtensionPageSender(sender)) {
      console.warn(`[background] rejecting ${RUNTIME_NOTIFIED_ELECTION} from non-extension sender url=${sender.url}`);
      sendResponse({ ok: false, error: "notified elections are not page-reachable" } satisfies RuntimeNotifiedElectionResponse);
      return false;
    }
    const { params } = message as RuntimeNotifiedElectionRequest;
    if (!params || typeof params.contextId !== "string" || typeof params.recordId !== "string") {
      sendResponse({ ok: false, error: "name the notification by its context and record" } satisfies RuntimeNotifiedElectionResponse);
      return false;
    }
    electionsPageGates
      .openNotified({ contextId: params.contextId, recordId: params.recordId, present: params.present === true })
      .then(sendResponse)
      .catch((e: unknown) => sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }));
    return true; // async sendResponse
  }

  if ((message as { type?: string })?.type === RUNTIME_ROOM_SESSION_GRANTS) {
    // Console only: a page can neither see nor stop a grant.
    if (!isExtensionPageSender(sender)) {
      sendResponse({ ok: false, error: "session grants are not page-reachable" } satisfies RuntimeRoomSessionGrantsResponse);
      return false;
    }
    const { params } = message as RuntimeRoomSessionGrantsRequest;
    if (params?.op === "stop" && typeof params.id === "string") roomPageGates.sessions.stop(params.id);
    sendResponse({ ok: true, result: roomPageGates.sessions.list() } satisfies RuntimeRoomSessionGrantsResponse);
    return false;
  }

  if ((message as { type?: string })?.type === RUNTIME_ROOM_OFFERS) {
    // Console only. A portal reaches its own community's offers through
    // `window.vtaWallet.rooms`, whose gates hold it to that community.
    if (!isExtensionPageSender(sender)) {
      console.warn(`[background] rejecting ${RUNTIME_ROOM_OFFERS} from non-extension sender url=${sender.url}`);
      sendResponse({ ok: false, error: "room offers are not page-reachable" } satisfies RuntimeRoomOffersResponse);
      return false;
    }
    const { params } = message as RuntimeRoomOffersRequest;
    (params?.op === "accept"
      ? roomOffers.accept({ communityDid: params.communityDid, member: params.member, roomId: params.roomId })
      : roomOffers.overview({ force: params?.op === "overview" && params.force === true })
    )
      .then((result) => sendResponse({ ok: true, result } satisfies RuntimeRoomOffersResponse))
      .catch((e: unknown) =>
        sendResponse({
          ok: false,
          error: e instanceof Error ? e.message : String(e),
          ...(e instanceof RoomOffersRefusal && e.code ? { code: e.code } : {}),
        } satisfies RuntimeRoomOffersResponse),
      );
    return true; // async sendResponse
  }

  if ((message as { type?: string })?.type === RUNTIME_ROOM_FILES_PREPARE) {
    // Console only, like the manager relay: a transfer moves a room's plaintext.
    if (!isExtensionPageSender(sender)) {
      console.warn(`[background] rejecting ${RUNTIME_ROOM_FILES_PREPARE} from non-extension sender url=${sender.url}`);
      sendResponse({ ok: false, error: "room files are not page-reachable" } satisfies RuntimeRoomFilesPrepareResponse);
      return false;
    }
    handleRoomFilesPrepare(message as RuntimeRoomFilesPrepareRequest)
      .then(sendResponse)
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) } satisfies RuntimeRoomFilesPrepareResponse),
      );
    return true; // async sendResponse
  }

  if ((message as { type?: string })?.type === RUNTIME_MANAGER_TASK) {
    // Extension pages only. A content script carries our extension id but not
    // our URL, and this relay does not stop to ask a human — so the gate is the
    // whole security boundary for the console's authority.
    if (!isExtensionPageSender(sender)) {
      // eslint-disable-next-line no-console
      console.warn(
        `[background] rejecting ${RUNTIME_MANAGER_TASK} from non-extension sender url=${sender.url}`,
      );
      sendResponse({ ok: false, error: "manager surface is not page-reachable" });
      return false;
    }
    handleManagerTask(message as RuntimeManagerTaskRequest)
      .then(sendResponse)
      // Same reply shape whichever hop failed. A rejection here is usually the
      // worker's own (no offscreen document, a dead sendMessage) and carries no
      // agent code, but the console should not have to care *where* a failure
      // came from to know how to read it.
      .catch((e: unknown) => sendResponse(relayFailure(e)));
    return true; // async sendResponse
  }

  if ((message as { type?: string })?.type === RUNTIME_DISCLOSE) {
    handleDisclose(message as RuntimeDiscloseRequest)
      .then(sendResponse)
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true; // async sendResponse
  }

  if ((message as { type?: string })?.type === RUNTIME_REQUEST_TASK) {
    handleRequestTask(message as RuntimeRequestTaskRequest)
      .then(sendResponse)
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true; // async sendResponse
  }

  if ((message as { type?: string })?.type === RUNTIME_APPROVER_IDENTITY) {
    handleApproverIdentity(message as RuntimeApproverIdentityRequest)
      .then(sendResponse)
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true; // async sendResponse
  }

  if ((message as { type?: string })?.type === RUNTIME_PASTED_LINK) {
    // The popup only: a pasted link is the person's own act (VTI-LNK-056). A
    // page cannot reach this type — it is not in the content script's table.
    if (!isExtensionPageSender(sender)) {
      sendResponse({ ok: false, error: "pasted links are opened from the wallet itself" });
      return false;
    }
    const link = String((message as RuntimePastedLinkRequest).link ?? "").trim();
    // The popup closes when the next window takes focus, so it is answered at
    // once: whether the text is a code the wallet opens. The outcome is a
    // notice (step-up) or the sign-in window itself.
    const parsed = parseTriggerLink(link, { now: Math.floor(Date.now() / 1000) });
    if (!parsed.ok) {
      sendResponse({ ok: false, error: stepUpReasonMessage(parsed.reason) } satisfies RuntimeStepUpLinkResponse);
      return false;
    }
    if (parsed.link.flow?.spec.name === "sign-in") {
      void readActiveConnection().then(async (active) => {
        if (!active.ok) {
          sendResponse({ ok: false, error: active.error } satisfies RuntimeStepUpLinkResponse);
          return;
        }
        sendResponse({ ok: true, result: { outcome: "opened" } } satisfies RuntimeStepUpLinkResponse);
        await openPastedSignIn(link);
      });
      return true; // async sendResponse
    }
    if (parsed.link.flow?.spec.name !== "step-up") {
      sendResponse({ ok: false, error: "This is not a sign-in or step-up code." } satisfies RuntimeStepUpLinkResponse);
      return false;
    }
    sendResponse({ ok: true, result: { outcome: "opened" } } satisfies RuntimeStepUpLinkResponse);
    void runStepUpLink(link)
      .catch((e: unknown): RuntimeStepUpLinkResponse => ({
        ok: false,
        error: e instanceof Error ? e.message : String(e),
      }))
      .then(notifyStepUpOutcome);
    return false;
  }

  if ((message as { type?: string })?.type === RUNTIME_APPROVE_STEP_UP) {
    handleApproveStepUp(message as RuntimeApproveStepUpRequest)
      .then(sendResponse)
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true; // async sendResponse
  }

  if ((message as { type?: string })?.type === RUNTIME_APPROVE_DECISION) {
    handleApproveDecision(message as RuntimeApproveDecisionRequest)
      .then(sendResponse)
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true; // async sendResponse
  }

  if ((message as { type?: string })?.type === RUNTIME_ATTEST_APPROVER) {
    handleAttestApprover(message as RuntimeAttestApproverRequest)
      .then(sendResponse)
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true; // async sendResponse
  }

  if ((message as { type?: string })?.type === RUNTIME_SIGN_TRUST_TASK) {
    handleSignTrustTask(message as RuntimeSignTrustTaskRequest)
      .then(sendResponse)
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true; // async sendResponse
  }

  if ((message as { type?: string })?.type === RUNTIME_VAULT_LIST) {
    handleVaultList(message as RuntimeVaultListRequest)
      .then(sendResponse)
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true; // async sendResponse
  }

  if ((message as { type?: string })?.type === RUNTIME_VAULT_UPSERT) {
    handleVaultUpsert(message as RuntimeVaultUpsertRequest)
      .then(sendResponse)
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true;
  }

  if ((message as { type?: string })?.type === RUNTIME_VAULT_DELETE) {
    handleVaultDelete(message as RuntimeVaultDeleteRequest)
      .then(sendResponse)
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true;
  }

  if ((message as { type?: string })?.type === RUNTIME_VAULT_RELEASE) {
    handleVaultRelease(message as RuntimeVaultReleaseRequest)
      .then(sendResponse)
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true;
  }

  if ((message as { type?: string })?.type === RUNTIME_VAULT_PROXY_LOGIN) {
    handleVaultProxyLogin(message as RuntimeVaultProxyLoginRequest)
      .then(sendResponse)
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true;
  }

  if ((message as { type?: string })?.type === RUNTIME_WALLET_PROFILE) {
    handleWalletProfile(message as RuntimeWalletProfileRequest)
      .then(sendResponse)
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true; // async sendResponse
  }

  if ((message as { type?: string })?.type === RUNTIME_VAULT_PROXY_LOGIN_PAGE) {
    handleVaultProxyLoginPage(message as RuntimeVaultProxyLoginPageRequest)
      .then(sendResponse)
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true;
  }

  if ((message as { type?: string })?.type === RUNTIME_VAULT_LIST_PAGE) {
    handleVaultListPage(message as RuntimeVaultListPageRequest)
      .then(sendResponse)
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true;
  }

  if ((message as { type?: string })?.type === RUNTIME_LOCK_WALLET) {
    // SW-side lock — clears this context's key cache.
    WebAuthnPrfSecretWrap.lock();
    // A locked wallet sends nothing without asking: every session grant ends.
    roomPageGates.sessions.endAll();
    // Forward to the offscreen doc (if running) so its cache
    // is flushed too. The offscreen path is fire-and-forget;
    // a missing offscreen doc is fine (it'll mint a fresh
    // wrap context the next time it boots).
    chrome.runtime
      .sendMessage({ target: OFFSCREEN_TARGET, type: OFFSCREEN_LOCK_WALLET })
      .catch(() => {
        /* no offscreen doc — nothing to flush */
      });
    // Tell open RP pages the wallet just went locked — any cached
    // session expecting the wallet to sign should be cleared.
    void broadcastWalletEvent("locked");
    sendResponse({ ok: true });
    return false;
  }

  if ((message as { type?: string })?.type === RUNTIME_LOGIN) {
    handleLogin(message as RuntimeLoginRequest)
      .then(sendResponse)
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true; // async sendResponse
  }

  if ((message as { type?: string })?.type === RUNTIME_LOGIN_DIDCOMM) {
    handleLoginDidcomm(message as RuntimeLoginDidcommRequest)
      .then(sendResponse)
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true; // async sendResponse
  }

  if ((message as { type?: string })?.type === RUNTIME_APPROVER_STATE) {
    handleApproverState()
      .then(sendResponse)
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true; // async sendResponse
  }

  if ((message as { type?: string })?.type === RUNTIME_RESOLVE_AGENT_NAME) {
    handleResolveAgentName(message as RuntimeResolveAgentNameRequest)
      .then(sendResponse)
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true; // async sendResponse
  }

  if ((message as { type?: string })?.type === RUNTIME_VERIFY_RP_DID) {
    handleVerifyRpDid(message as RuntimeVerifyRpDidRequest)
      .then(sendResponse)
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true; // async sendResponse
  }

  if ((message as { type?: string })?.type === RUNTIME_APPROVE_SESSION_STEP_UP) {
    handleApproveSessionStepUp(message as RuntimeApproveSessionStepUpRequest)
      .then(sendResponse)
      .catch((e: unknown) =>
        sendResponse({ ok: false, error: e instanceof Error ? e.message : String(e) }),
      );
    return true; // async sendResponse
  }

  if ((message as { type?: string })?.type === RUNTIME_CONSENT_RESULT) {
    // Settle first, then acknowledge. The popup awaits this response before it
    // closes, so its window cannot be removed — which reads as a denial — until
    // the decision has already landed (VTI-40).
    const matched = deliverConsentResult(pendingConsents, message as RuntimeConsentResult);
    sendResponse({ ok: true, matched });
    return false;
  }

  return false;
}

export {};
