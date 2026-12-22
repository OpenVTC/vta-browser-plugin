// Page-world provider — injected into the RP page by `content.ts` and
// exposed as `window.vtaWallet`. Runs in the page's own JS context, so it
// has NO access to `chrome.*`; it speaks to the content script purely via
// `window.postMessage` using the bridge protocol.

import type {
  NotificationsPageOp,
  PageInvitationAnswerView,
  PageNotificationsView,
  ApproveDecisionParams,
  ApproveStepUpParams,
  ApproverIdentityParams,
  ApproverIdentityResult,
  ApproverStatementResult,
  AttestApproverParams,
  BridgeMethod,
  RequestTaskParams,
  ApiGetParams,
  ApiGetResult,
  ApiPostParams,
  ContentResponse,
  DidcommLoginParams,
  LoginParams,
  LoginResult,
  MediatorStatusResult,
  ProxyLoginParams,
  SignTrustTaskParams,
  SignTrustTaskResult,
  ApproveSessionStepUpParams,
  ApproveSessionStepUpResult,
  VaultListParams,
  VaultListResultView,
  VaultProxyLoginResultView,
  WalletProfileParams,
  WalletProfileResult,
  RoomsPageOp,
  DirectoryPageOp,
  PageEntryMark,
  PageMarkList,
  PageMarksView,
  PageVerifiedFieldsView,
  GitPageOp,
  PageGitLinkView,
  PagePaymentApproverResult,
  PaymentsPageOp,
  ElectionsPageOp,
  PageElection,
  PageElectionView,
  PageTicketView,
  PageTicketsView,
  PageVoteView,
  PageCheckVoteView,
  PageGitUnlinkView,
  PagePublishedCardView,
  PageRoomView,
  PageRoomInfoView,
  PageListingView,
  PageConversationView,
  PageRecordView,
  RoomFilesPageMessage,
  PageRoomWatchState,
  RoomWatchPageEvent,
} from "./bridge-protocol.js";
import type { PageOfferView } from "./room-offers-policy.js";
import type { PageErrorCode } from "./page-error.js";

// Bundled as a standalone page-world script, so it must be self-contained
// (no shared-chunk imports). Inline the protocol constants — keep in sync
// with `bridge-protocol.ts`.
const INPAGE_SOURCE = "vta-wallet/inpage";
const CONTENT_SOURCE = "vta-wallet/content";

interface VtaWallet {
  /**
   * Propose a Trust Task for the user's agent to execute.
   *
   * The generic relay, and the successor to the per-action methods below. The
   * page supplies a type URI and a payload — **and nothing else**. The device
   * mints the envelope inside its own trust boundary and stamps the origin the
   * browser attested; the wallet never counter-signs a document the page wrote.
   *
   * Resolves with whatever the agent replied, **including a refusal**. A task the
   * agent's policy gates on human approval comes back as a `requireConsent`
   * rejection carrying the digest this page should display, so the user can match
   * it against the code on their approving device. That is a result to render,
   * not an error to swallow.
   */
  requestTask(params: RequestTaskParams): Promise<Record<string, unknown>>;
  /** Sign in to the RP with `auth/challenge/0.1` then `auth/authenticate/0.3`,
   *  sent to `{baseUrl}/trust-tasks` and addressed to `rpDid`. Pass
   *  `sessionKey` (a `did:key` the page holds) to have the RP bind it to the
   *  session, so later calls can be signed without the wallet. Resolves with
   *  the RP-issued session tokens. Rejects if the user denies, the key is not
   *  a `did:key`, or the login fails.
   *
   *  @deprecated Legacy sign-in, kept working (sign-in contract C7). New pages
   *  should sign members in with a trigger link instead: show the
   *  `auth/oob` sign-in code as a QR code wrapped in a link to the same text
   *  (`@openvtc/rp-sdk/browser`'s `createSignIn`), and the wallet takes the
   *  click. Offer this method only behind an "Using an older wallet?" link. A
   *  removal date will be set later. */
  login(params: LoginParams): Promise<LoginResult>;
  /** Request a DIDComm login (authcrypt-sender auth via the RP's
   *  mediator). Same result shape as `login`.
   *
   *  @deprecated Legacy sign-in, kept working (sign-in contract C7). New pages
   *  should sign members in with a trigger link instead: show the
   *  `auth/oob` sign-in code as a QR code wrapped in a link to the same text
   *  (`@openvtc/rp-sdk/browser`'s `createSignIn`), and the wallet takes the
   *  click. Offer this method only behind an "Using an older wallet?" link. A
   *  removal date will be set later. */
  loginDidcomm(params: DidcommLoginParams): Promise<LoginResult>;
  /** Approve the step-up of an existing `aal1` session to `aal2`. The page
   *  opens the step-up itself, with its own session key, and passes the RP's
   *  signed `approve-request` it got back; the wallet verifies it, asks the
   *  human, and returns its signed `approve-response` for the page to send.
   *  The wallet is given no session token. Refused unless `rpDid` is the one
   *  this origin's approved `login()` pinned. */
  approveSessionStepUp(params: ApproveSessionStepUpParams): Promise<ApproveSessionStepUpResult>;
  /** Perform an authenticated GET via the wallet (not subject to the
   *  page's cross-origin CORS). Returns the status + parsed body. */
  apiGet(params: ApiGetParams): Promise<ApiGetResult>;
  /** Perform an authenticated POST via the wallet (not subject to CORS). */
  apiPost(params: ApiPostParams): Promise<ApiGetResult>;
  /** Query the wallet's warm mediator-session status (connection indicator). */
  mediatorStatus(): Promise<MediatorStatusResult>;
  /** Sign a Trust-Task envelope. Default signer is the wallet's holder
   *  did:key — adds an `eddsa-jcs-2022` Data Integrity proof and returns
   *  the resulting envelope. The caller sets `recipient` (audience
   *  binding) before calling. It must be the RP DID this origin is
   *  pinned to by an approved `login()`, `loginDidcomm()` or
   *  `proxyLogin()`; any other recipient, or an origin with no pin, is
   *  refused before any prompt.
   *
   *  To sign as a vault entry's principal DID (after a
   *  `vault/proxy-login` session where the RP authenticated the session
   *  as that DID), pass `asDid` and ensure `envelope.issuer === asDid`.
   *  The wallet routes via `vault/sign-trust-task/0.1` so the long-term
   *  signing key never leaves the VTA. */
  signTrustTask(params: SignTrustTaskParams): Promise<SignTrustTaskResult>;
  /** VTA-proxied login (vault/proxy-login/0.2). The VTA mints a session
   *  credential (SIOP id_token for did-self-issued entries) on the
   *  holder's behalf and returns it in a SessionBlob. The long-term
   *  signing key never leaves the VTA. The caller threads its
   *  `nonce` (typically the RP's `/auth/challenge` value) so the
   *  resulting id_token passes the RP's nonce verification.
   *
   *  **Omit `entryId`.** The wallet resolves the entry from this page's origin,
   *  and on a first visit asks the user which identity to sign in as and
   *  remembers the answer. Naming an entry means first calling `vaultList()`
   *  to learn one, which costs a second consent prompt and shows this site the
   *  rest of the user's vault.
   *
   *  @deprecated Legacy sign-in, kept working (sign-in contract C7). New pages
   *  should sign members in with a trigger link instead: show the
   *  `auth/oob` sign-in code as a QR code wrapped in a link to the same text
   *  (`@openvtc/rp-sdk/browser`'s `createSignIn`), and the wallet takes the
   *  click. Offer this method only behind an "Using an older wallet?" link. A
   *  removal date will be set later. */
  proxyLogin(params: ProxyLoginParams): Promise<VaultProxyLoginResultView>;
  /** Which persona this site knows the user as, resolving or binding one.
   *
   *  Mints nothing and issues no session — it answers a question. On a site
   *  with no persona bound the user is asked to pick one and it is remembered;
   *  after that this is a lookup.
   *
   *  For an RP whose `/auth/challenge` is bound to the persona DID, this is the
   *  first call: the DID it returns is what the challenge is requested for, and
   *  the `entryId` goes straight into `proxyLogin` so the wallet does not
   *  repeat the lookup.
   *
   *      const { did, entryId } = await wallet.walletProfile({ target });
   *      const { challenge } = await postChallenge(did);
   *      await wallet.proxyLogin({ entryId, nonce: challenge, target });
   *
   *  `bound: true` means the persona was just created, so the relying party has
   *  never seen it and may refuse the sign-in until it is on its access list. */
  walletProfile(params: WalletProfileParams): Promise<WalletProfileResult>;
  /** Enumerate vault entries (metadata only, no secret material) via
   *  vault/list/0.4. Each returned entry's `principalDid` is the DID the entry
   *  would act AS when used in a proxy-login call.
   *
   *  Not needed to *drive* a proxy login — `proxyLogin({})` resolves the entry
   *  itself. Reach for this only when the page has something to show about the
   *  user's other entries, and expect a consent prompt: enumerating a vault to
   *  the site it belongs to is a disclosure, not a lookup. */
  vaultList(params: VaultListParams): Promise<VaultListResultView>;
  /** The wallet's step-up approver `did:key` for `audience` — one per relying
   *  party, so communities cannot correlate the user by it. Signs nothing.
   *  `audience` must be the relying party this origin signed in to. */
  approverIdentity(params: ApproverIdentityParams): Promise<ApproverIdentityResult>;
  /** Answer an operation-bound step-up (`auth/step-up/approve-request/0.5`)
   *  with the approver for `audience`. The wallet refuses unless its approver
   *  is among `request.approvers` and `request.boundTo` is the digest of
   *  `operation`; it shows the reason, the operation and the community, takes
   *  a user-verification gesture, and returns a signed
   *  `auth/step-up/approver/attest/0.1` statement (`purpose: stepUp`). */
  approveStepUp(params: ApproveStepUpParams): Promise<ApproverStatementResult>;
  /** The approver's enrolment statement (attest/0.1, `purpose: enrol`) over the
   *  relying party's `challenge`, bound to `boundTo`, after a gesture. */
  attestApprover(params: AttestApproverParams): Promise<ApproverStatementResult>;
  /** Vouch for a VTC administrator's `task-consent/decision/0.2` with the
   *  approver for `audience` (attest/0.1, `purpose: decision`). The wallet
   *  recomputes `decision.payloadDigest` from `action` and refuses on a
   *  mismatch; it shows the action, the decision (approve/deny) and the
   *  community, takes a user-verification gesture, and returns the signed
   *  statement. The decision carrying it, signed `asDid` `subject` through
   *  `signTrustTask`, is then signed once without a second prompt. */
  approveDecision(params: ApproveDecisionParams): Promise<ApproverStatementResult>;
  /** Data rooms, for the community's own portal (VTI `data-rooms-files.md`
   *  §8.5). Every call names `hostDid` — the community whose portal this page
   *  is — and is refused unless this page's origin is that DID document's
   *  `SignInPortal`. A page sees only the rooms the member shared with it, in
   *  the wallet's own window; reads need nothing more, and every write is
   *  confirmed by the member. Nothing here returns a key, a presentation or a
   *  signed document. */
  rooms: VtaWalletRooms;
  /** The member's directory card, for the community's own portal
   *  (`vtc/directory/card/publish`). Refused unless this page's origin is the
   *  `SignInPortal` of `hostDid`'s DID document. The wallet reads the card as the
   *  member, shows them every value and that anyone can read it, and publishes
   *  only if they agree; the page gets where the card stands, never the card
   *  or a signature. */
  directory: VtaWalletDirectory;
  /** The member's forge accounts at the community, for its own portal
   *  (`git-ns/account/{link,unlink}`). Refused unless this page's origin is the
   *  `SignInPortal` of `hostDid`'s DID document. The wallet asks the member,
   *  signs as them, and for a link opens the forge's page and shows any code in
   *  its own window; the page gets the link's id to follow it, never the code. */
  git: VtaWalletGit;
  /** The member's payment approval device at the community, for its own portal
   *  (`payments/community/approvers/enrol/*`). Refused unless this page's
   *  origin is the `SignInPortal` of `hostDid`'s DID document. The person
   *  approves with the approver's gesture in the wallet's own window; the
   *  wallet signs as the member and enrols this wallet's approver for the
   *  community, which then approves only the member's own card payments. */
  payments: VtaWalletPayments;
  /** The member's elections at the community, for its own portal
   *  (`vtc/elections/*` through the member's VTA). Refused unless this page's
   *  origin is the `SignInPortal` of `hostDid`'s DID document. Taking a ticket
   *  and voting are decided in the wallet's own window; the ballot is filled in
   *  there and sent by the wallet to the ballot box, so the page never sees a
   *  choice — nor, from `vote`, whether a vote was cast. */
  elections: VtaWalletElections;
  /** The member's held notifications of the events programme's kinds, for the
   *  community's own portal. Refused unless this page's origin is the
   *  `SignInPortal` of `hostDid`'s DID document. Only the reference is given —
   *  identifier, the task that opens it, audience, period, status — never who
   *  sent it; an invitation only the member's own key may answer is answered in
   *  the wallet's own window. */
  notifications: VtaWalletNotifications;
}

/** `window.vtaWallet.notifications`. `member` is the DID the page says is
 *  signed in: a hint among the wallet's identities there. */
export interface VtaWalletNotifications {
  /** The notifications the member's agent holds that this community holds the
   *  thing of, addressed to the member's identity here: `event`, `bookingHost`,
   *  `schedulingPoll`, `eventFeedback`, `eventSpeaker`, or those of `kinds`.
   *  Never prompts and tells nobody anything. */
  list(p: { hostDid: string; member?: string; kinds?: string[] }): Promise<PageNotificationsView>;
  /** Answer an invitation to host a team booking page or to speak, by its
   *  `recordId`: the member decides in the wallet's window (and, accepting to
   *  speak, gives the name the programme shows), and the wallet signs as them
   *  and sends it. A refusal or a closed window rejects. */
  answer(p: { hostDid: string; recordId: string; accept: boolean; member?: string }): Promise<PageInvitationAnswerView>;
}

/** `window.vtaWallet.elections`. `member` is the DID the page says is signed
 *  in: a hint among the wallet's identities there. */
export interface VtaWalletElections {
  /** The elections the community lets the member vote in, and whether it has
   *  issued their ticket. Never prompts. */
  list(p: { hostDid: string; member?: string }): Promise<{ elections: PageElection[] }>;
  /** One election: what it asks and how it is run. Prompts only to read an
   *  election the community shows nobody but members of `memberOf`, a party
   *  that is itself its member (VTI-VOT-015): the member first chooses, in the
   *  wallet's window, whether to show the community that membership. Such an
   *  election is never in `list`; the page learns of it from a link. */
  show(p: { hostDid: string; electionId: string; member?: string; memberOf?: string }): Promise<PageElectionView>;
  /** Ask to take the member's ticket: they decide in the wallet's window. */
  takeTicket(p: { hostDid: string; electionId: string; member?: string; memberOf?: string }): Promise<PageTicketView>;
  /** Ask to take the member's tickets for several elections (a board's ideas):
   *  they decide once, in one wallet window listing each. Each ticket is still
   *  its own request to the community, a random pause apart, so this resolves
   *  some seconds after the member agrees. An election shown only to a party's
   *  members comes back `unavailable`: take that one with `takeTicket`. */
  takeTickets(p: { hostDid: string; electionIds: string[]; member?: string }): Promise<PageTicketsView>;
  /** Ask to vote: the wallet opens its ballot. With no ticket held it takes one
   *  instead and stops (`ticketTaken: true`) — vote later. Resolves when the
   *  wallet's window closes, whatever the member did there. */
  vote(p: { hostDid: string; electionId: string; member?: string; memberOf?: string }): Promise<PageVoteView>;
  /** After voting closes, ask the wallet to check the member's vote against the
   *  board the community kept at close (VTI-VOT-053). The answer is shown in
   *  the wallet's own window; this resolves when it closes, telling the page
   *  nothing — not even whether the member voted. */
  checkVote(p: { hostDid: string; electionId: string; member?: string; memberOf?: string }): Promise<PageCheckVoteView>;
}

/** `window.vtaWallet.payments`. */
export interface VtaWalletPayments {
  /** Enrol this wallet as one of the member's payment approval devices at
   *  `hostDid`. `label` names it in the member's list (1–64 characters).
   *  Resolves with the device once bound, or with `held` when the community
   *  waits for one of the member's existing devices to approve it; then call
   *  again with `resume: held.enrollmentId` after they have. */
  enrolApprover(p: { hostDid: string; member?: string; label?: string; resume?: string }): Promise<PagePaymentApproverResult>;
}

/** `window.vtaWallet.git`. */
export interface VtaWalletGit {
  /** Begin linking the member's account on `forge`. Follow it with
   *  `git-ns/account/link-status` by the returned `linkId`. */
  linkAccount(p: { hostDid: string; forge: string; member?: string }): Promise<PageGitLinkView>;
  /** Unlink the member's account on `forge`; `accountId` is the account as the
   *  page last read it, so a re-link since is never removed. */
  unlinkAccount(p: { hostDid: string; forge: string; accountId?: string; member?: string }): Promise<PageGitUnlinkView>;
}

/** `window.vtaWallet.directory`. */
export interface VtaWalletDirectory {
  /** Publish the member's card beyond the community. `member` is the DID the
   *  page says is signed in: a hint among the wallet's identities there. */
  publishCard(p: { hostDid: string; member?: string }): Promise<PagePublishedCardView>;
  /** The member's own marks on this community's members — stars, petnames and
   *  their lists — from their own agent, never from the community. The first
   *  call from a community asks the member, once, whether its portal may show
   *  them; a refusal rejects. Read the directory as you would without them and
   *  apply them on the page. */
  marks(p: { hostDid: string; member?: string }): Promise<PageMarksView>;
  /** Change the member's marks on one entry: a star, a petname (or
   *  `removePetname`), the set of lists it is on. Resolves with the entry's
   *  marks now. */
  mark(p: {
    hostDid: string;
    member?: string;
    entryId: string;
    starred?: boolean;
    petname?: string;
    removePetname?: true;
    lists?: string[];
  }): Promise<PageEntryMark>;
  /** Create one of the member's lists (no `listId`), or rename or recolour one. */
  putList(p: { hostDid: string; member?: string; listId?: string; name?: string; colour?: string }): Promise<PageMarkList>;
  /** Delete one of the member's lists; contacts on it stay. */
  deleteList(p: { hostDid: string; member?: string; listId: string }): Promise<{ deleted: boolean }>;
  /** Fill the member's `credential`-sourced fields from a credential their
   *  agent holds. The wallet finds the credentials the fields accept, and the
   *  member picks one and sees every claim it discloses to the community; a
   *  refusal rejects. All the fields must read one credential type. Resolves
   *  with the verified values now on the card. */
  presentCredential(p: { hostDid: string; member?: string; fields: string[] }): Promise<PageVerifiedFieldsView>;
}

/** Progress of a file transfer, for a progress bar. */
export interface RoomTransferProgress {
  stage: string;
  done?: number;
  total?: number;
}

export interface VtaWalletRooms {
  /** The rooms the member has shared with this page. Never prompts. */
  list(params: { hostDid: string }): Promise<{ rooms: PageRoomView[] }>;
  /** Ask the member which of their rooms to share with this page; resolves with
   *  every room shared. `suggest` pre-ticks one the page links to; `member`
   *  is who the page says is signed in, which picks among the identities the
   *  wallet holds for this community and never adds one. */
  choose(params: { hostDid: string; suggest?: string; member?: string }): Promise<{
    rooms: PageRoomView[];
    refused: { roomId: string; reason: string }[];
  }>;
  /** Stop using a room here. The member can also revoke it in the wallet. */
  forget(params: { hostDid: string; roomId: string }): Promise<{ forgotten: boolean }>;
  /** The room's tier, epoch, limits and usage, and who the member is in it. */
  info(params: { hostDid: string; roomId: string }): Promise<PageRoomInfoView>;
  /** The room's records: metadata, never bodies. */
  browse(params: { hostDid: string; roomId: string; prefix?: string; sinceVersion?: number }): Promise<PageListingView>;
  /** One record, verified. */
  read(params: { hostDid: string; roomId: string; key: string }): Promise<PageRecordView>;
  /** Every room this community has offered the identities the member uses here,
   *  and where each stands — `offered`, `joined`, `unfinished` (accepted
   *  somewhere, here or elsewhere, and not finished), `needsReadmission`,
   *  `removed` — as the member's other surfaces show it too: the community's
   *  record beside the member's agent's keys. Label, tier, actions and dates —
   *  never an offer's credentials. Never prompts. `needsOrigin` when the member has not yet let the wallet reach
   *  the community (they allow it from the wallet's console, or when sharing a
   *  room here). */
  offers(params: { hostDid: string }): Promise<{ offers: PageOfferView[]; needsOrigin?: string }>;
  /** Ask the member to accept one offer, or finish one accepted anywhere and not
   *  joined. The wallet shows its own window naming the community, the room and
   *  the identity it joins as; the member decides there. `member` picks among the identities offered the room. To use the
   *  room here afterwards, share it (`choose`, with `suggest: roomId`). */
  acceptOffer(params: { hostDid: string; roomId: string; member?: string }): Promise<{
    roomId: string;
    member: string;
    visibility: string;
    joined: boolean;
    epoch?: number;
    resumed: boolean;
  }>;
  /** The room as a reader shows it — its records listed, read, verified and put
   *  through the reading rules: notes and messages, replies, reactions,
   *  withdrawals, `writtenAt` ordering, edits, and members' own names. Oldest
   *  first. Never prompts. */
  conversation(params: { hostDid: string; roomId: string }): Promise<PageConversationView>;
  /** Write a note as the member, after they confirm it. */
  putNote(params: {
    hostDid: string;
    roomId: string;
    title: string;
    body?: string;
    description?: string;
    tags?: string[];
  }): Promise<{ key: string; version: number }>;
  /** Write a chat message as the member — text, no title — after they confirm it.
   *  It reads as a message in every reader (`kind: "message"` where the room
   *  takes it, else an untitled record). `replyTo` names the record it answers;
   *  the wallet shows the member what that is, and refuses with
   *  `recordMembersNotListed` — writing nothing — where the room takes no replies. */
  putMessage(params: {
    hostDid: string;
    roomId: string;
    body: string;
    replyTo?: { key: string; version?: number };
  }): Promise<{ key: string; version: number }>;
  /** React to a record with `value` (one emoji or a short word: no line break,
   *  at most 64 characters), after the member confirms it. Refused with
   *  `recordMembersNotListed` where the room takes no reactions. */
  react(params: { hostDid: string; roomId: string; key: string; version?: number; value: string }): Promise<{
    key: string;
    version: number;
  }>;
  /** Take back the member's own reaction `value` on a record, after they confirm
   *  it. `withdrawn` counts the reaction records taken back: 0 when they had none there. */
  unreact(params: { hostDid: string; roomId: string; key: string; value: string }): Promise<{ withdrawn: number }>;
  /**
   * Be told when a shared room changes, instead of reading it on a timer. The
   * wallet asks the member's agent to watch the room, and `onEvent` hears:
   * `changed` (the room moved past what was read — read it again, then call
   * `read(version)`), `state` (where the watch stands: while it is `refused` or
   * `unavailable`, fall back to reading on a timer), `failed` (with a
   * `VtaWalletError`'s `code`: `notShared`, `originNotPermitted`, …) and
   * `closed` (the watch ended: `stop`, the wallet restarted, or a failure —
   * watch again to resume). Nothing of what changed is ever sent.
   */
  watch(
    params: { hostDid: string; roomId: string; sinceVersion?: number },
    onEvent: (e: RoomWatchEvent) => void,
  ): RoomWatchHandle;
  /** A record's file, once the whole of it has verified against its author's digest. */
  getFile(params: {
    hostDid: string;
    roomId: string;
    key: string;
    onProgress?: (p: RoomTransferProgress) => void;
  }): Promise<{
    file: { name: string; mediaType?: string; size: number };
    author: string;
    version: number;
    title?: string;
    description?: string;
    tags?: string[];
    blob: Blob;
  }>;
  /** Encrypt and add a file as the member, after they confirm it. */
  putFile(params: {
    hostDid: string;
    roomId: string;
    file: Blob;
    name: string;
    title?: string;
    description?: string;
    tags?: string[];
    onProgress?: (p: RoomTransferProgress) => void;
  }): Promise<{ key: string; version: number; size: number }>;
}

/** What a page's room watch hears (`rooms.watch`). */
export type RoomWatchEvent =
  | { type: "changed"; latestVersion: number }
  | { type: "state"; state: PageRoomWatchState }
  | { type: "failed"; error: VtaWalletError }
  | { type: "closed" };

/** A page's hold on one room's watch. */
export interface RoomWatchHandle {
  /** Say the room was read to `version` (the highest record version read): a watch that fired or lapsed is armed again from there. */
  read(version?: number): void;
  /** End the watch. The wallet cancels it at the member's agent. */
  stop(): void;
}

declare global {
  interface Window {
    vtaWallet?: VtaWallet;
  }
}

/**
 * What every `window.vtaWallet.*` call rejects with (docs/page-bridge-errors.md):
 * an `Error` named `VtaWalletError` whose `message` is the wallet's words, for
 * the member, and whose `code` is the machine-readable reason — a Trust Task
 * error code's local name when the community or the member's agent refused, or
 * one of the wallet's own codes (`page-error.ts` `WALLET_ERROR_CODES`). Switch
 * on `code`, never on `message`: the message is reworded freely.
 */
export interface VtaWalletError extends Error {
  name: "VtaWalletError";
  code: PageErrorCode;
}

/** Same rule as `page-error.ts` `PAGE_CODE`, inlined: this script imports nothing. */
const PAGE_CODE = /^[a-z][A-Za-z0-9]{0,63}$/;

function walletError(message: unknown, code: unknown): VtaWalletError {
  const err = new Error(typeof message === "string" ? message : String(message)) as VtaWalletError;
  err.name = "VtaWalletError";
  err.code = typeof code === "string" && PAGE_CODE.test(code) ? code : "unclassified";
  return err;
}

const pending = new Map<
  string,
  { resolve: (r: unknown) => void; reject: (e: Error) => void }
>();

window.addEventListener("message", (event: MessageEvent) => {
  // Only accept responses this same window posted to itself from the
  // content script. (The content script re-posts with `window.postMessage`,
  // so `event.source === window` and origin === our own.)
  if (event.source !== window) return;
  const data = event.data as
    | ContentResponse
    | { source: typeof CONTENT_SOURCE; kind: "event"; event: string; detail?: unknown }
    | undefined;
  if (!data || data.source !== CONTENT_SOURCE) return;

  // Broadcast events (`{ kind: "event", event: "ready" | "unlocked" | … }`)
  // are re-dispatched on `window` so RPs can listen via
  // `window.addEventListener("vtawallet:unlocked", …)`. No promise to
  // resolve — it's a lifecycle signal, not a request/response.
  if ("kind" in data && data.kind === "event") {
    window.dispatchEvent(
      new CustomEvent(`vtawallet:${data.event}`, { detail: data.detail }),
    );
    return;
  }

  if ("kind" in data && (data as { kind?: unknown }).kind === "roomFile") {
    const frame = data as unknown as { id: string; msg: RoomFilesPageMessage | { kind: "closed" } };
    transfers.get(frame.id)?.(frame.msg);
    return;
  }

  if ("kind" in data && (data as { kind?: unknown }).kind === "roomWatch") {
    const frame = data as unknown as { id: string; msg: RoomWatchPageEvent | { kind: "closed" } };
    watches.get(frame.id)?.(frame.msg);
    return;
  }

  // Otherwise it's a request/response — fulfil the pending promise.
  if (!("id" in data)) return;
  const entry = pending.get(data.id);
  if (!entry) return;
  pending.delete(data.id);
  if (data.ok) entry.resolve(data.result);
  else entry.reject(walletError(data.error, data.code));
});

// `BridgeMethod`, not a copy of it. This used to inline the same union, and the
// copy silently went stale the moment a method was added — the union grew, this
// did not, and the new method failed to typecheck at its own call site with an
// error naming every method *but* the one being added.
function call<T>(
  method: BridgeMethod,
  params:
    | LoginParams
    | DidcommLoginParams
    | ApproveSessionStepUpParams
    | ApiGetParams
    | ApiPostParams
    | SignTrustTaskParams
    | ProxyLoginParams
    | WalletProfileParams
    | VaultListParams
    | RequestTaskParams
    | ApproverIdentityParams
    | ApproveStepUpParams
    | AttestApproverParams
    | ApproveDecisionParams
    | RoomsPageOp
    | DirectoryPageOp
    | GitPageOp
    | PaymentsPageOp
    | ElectionsPageOp
    | NotificationsPageOp
    | Record<string, never>,
): Promise<T> {
  const id = crypto.randomUUID();
  return new Promise<T>((resolve, reject) => {
    pending.set(id, { resolve: (r) => resolve(r as T), reject });
    window.postMessage({ source: INPAGE_SOURCE, id, method, params }, window.origin);
  });
}

/** Say once per page, in the developer console, that a legacy sign-in method
 *  was used. The call itself is unchanged (sign-in contract C7). */
const warnedLegacy = new Set<string>();
function legacy<T>(method: "login" | "loginDidcomm" | "proxyLogin", run: () => Promise<T>): Promise<T> {
  if (!warnedLegacy.has(method)) {
    warnedLegacy.add(method);
    console.warn(
      `[vtaWallet] ${method}() is deprecated legacy sign-in. Use wallet sign-in with a trigger link ` +
        `(a clickable auth/oob sign-in code); keep ${method}() behind an "Using an older wallet?" link.`,
    );
  }
  return run();
}

// ── Room watches ─────────────────────────────────────────────────────────────
//
// One id per watch; the content script opens one port per id. The page pings
// the port while it watches, which keeps the wallet's background awake to pass
// the signal on; it carries nothing.

const watches = new Map<string, (msg: RoomWatchPageEvent | { kind: "closed" }) => void>();
const WATCH_PING_MS = 20_000;

function postWatchFrame(id: string, msg: unknown): void {
  window.postMessage({ source: INPAGE_SOURCE, kind: "roomWatch", id, msg }, window.origin);
}

function watchRoom(
  params: Parameters<VtaWalletRooms["watch"]>[0],
  onEvent: Parameters<VtaWalletRooms["watch"]>[1],
): RoomWatchHandle {
  const id = crypto.randomUUID();
  let ended = false;
  const emit = (e: RoomWatchEvent) => {
    try {
      onEvent(e);
    } catch {
      // The page's handler threw: its problem, not the watch's.
    }
  };
  const end = () => {
    if (ended) return;
    ended = true;
    clearInterval(ping);
    watches.delete(id);
  };
  watches.set(id, (msg) => {
    switch (msg.kind) {
      case "changed":
        emit({ type: "changed", latestVersion: msg.latestVersion });
        return;
      case "state":
        emit({ type: "state", state: msg.state });
        return;
      case "failed":
        emit({ type: "failed", error: walletError(msg.error, msg.code) });
        return;
      case "closed":
        end();
        emit({ type: "closed" });
        return;
    }
  });
  const ping = setInterval(() => postWatchFrame(id, { kind: "ping" }), WATCH_PING_MS);
  postWatchFrame(id, {
    kind: "watch",
    hostDid: params.hostDid,
    roomId: params.roomId,
    ...(params.sinceVersion !== undefined ? { sinceVersion: params.sinceVersion } : {}),
  });
  return {
    read: (version) => {
      if (!ended) postWatchFrame(id, { kind: "read", ...(version !== undefined ? { version } : {}) });
    },
    stop: () => {
      if (ended) return;
      postWatchFrame(id, { kind: "stop" });
      end();
    },
  };
}

// ── Room-file transfers ──────────────────────────────────────────────────────
//
// One id per transfer; the content script opens one port per id. Bytes cross
// as base64url, in slices, because the extension's ports carry JSON.

const transfers = new Map<string, (msg: RoomFilesPageMessage | { kind: "closed" }) => void>();
const SLICE_BYTES = 256 * 1024;

function toB64u(bytes: Uint8Array): string {
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function fromB64u(text: string): Uint8Array {
  const pad = text.length % 4 === 0 ? "" : "=".repeat(4 - (text.length % 4));
  const bin = atob(text.replace(/-/g, "+").replace(/_/g, "/") + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function postFrame(id: string, msg: unknown): void {
  window.postMessage({ source: INPAGE_SOURCE, kind: "roomFile", id, msg }, window.origin);
}

function getRoomFile(params: Parameters<VtaWalletRooms["getFile"]>[0]): ReturnType<VtaWalletRooms["getFile"]> {
  const id = crypto.randomUUID();
  const { onProgress, ...open } = params;
  return new Promise((resolve, reject) => {
    const parts: Uint8Array[] = [];
    let meta: Extract<RoomFilesPageMessage, { kind: "got" }> | undefined;
    transfers.set(id, (msg) => {
      switch (msg.kind) {
        case "progress":
          onProgress?.({ stage: msg.stage, ...(msg.done !== undefined ? { done: msg.done } : {}), ...(msg.total !== undefined ? { total: msg.total } : {}) });
          return;
        case "got":
          meta = msg;
          return;
        case "data":
          parts.push(fromB64u(msg.data));
          return;
        case "done": {
          transfers.delete(id);
          postFrame(id, { kind: "cancel" });
          if (!meta) return reject(walletError("the wallet finished a download it never described", "unclassified"));
          const { kind: _kind, ...rest } = meta;
          void _kind;
          const type = meta.file.mediaType ?? "application/octet-stream";
          resolve({ ...rest, blob: new Blob(parts as BlobPart[], { type }) });
          return;
        }
        case "failed":
          transfers.delete(id);
          reject(walletError(msg.error, msg.code));
          return;
        case "closed":
          transfers.delete(id);
          reject(walletError("the wallet stopped the download", "walletUnavailable"));
          return;
        default:
          return;
      }
    });
    postFrame(id, { kind: "get", hostDid: open.hostDid, roomId: open.roomId, key: open.key });
  });
}

function putRoomFile(params: Parameters<VtaWalletRooms["putFile"]>[0]): ReturnType<VtaWalletRooms["putFile"]> {
  const id = crypto.randomUUID();
  const { onProgress, file, ...meta } = params;
  return new Promise((resolve, reject) => {
    transfers.set(id, (msg) => {
      switch (msg.kind) {
        case "progress":
          onProgress?.({ stage: msg.stage, ...(msg.done !== undefined ? { done: msg.done } : {}), ...(msg.total !== undefined ? { total: msg.total } : {}) });
          return;
        case "ready":
          // The member confirmed: send the bytes, in order, then end.
          void (async () => {
            for (let at = 0; at < file.size; at += SLICE_BYTES) {
              const slice = new Uint8Array(await file.slice(at, at + SLICE_BYTES).arrayBuffer());
              postFrame(id, { kind: "data", data: toB64u(slice) });
            }
            postFrame(id, { kind: "end" });
          })().catch((e: unknown) => {
            transfers.delete(id);
            postFrame(id, { kind: "cancel" });
            reject(walletError(e instanceof Error ? e.message : String(e), "unclassified"));
          });
          return;
        case "put":
          transfers.delete(id);
          postFrame(id, { kind: "cancel" });
          resolve({ key: msg.key, version: msg.version, size: msg.size });
          return;
        case "failed":
          transfers.delete(id);
          reject(walletError(msg.error, msg.code));
          return;
        case "closed":
          transfers.delete(id);
          reject(walletError("the wallet stopped the upload", "walletUnavailable"));
          return;
        default:
          return;
      }
    });
    postFrame(id, {
      kind: "put",
      hostDid: meta.hostDid,
      roomId: meta.roomId,
      name: meta.name,
      size: file.size,
      ...(file.type ? { mediaType: file.type } : {}),
      ...(meta.title !== undefined ? { title: meta.title } : {}),
      ...(meta.description !== undefined ? { description: meta.description } : {}),
      ...(meta.tags !== undefined ? { tags: meta.tags } : {}),
    });
  });
}

// Define the provider once. A second injection (e.g. SPA re-navigation that
// re-runs the content script) must not clobber an existing one.
if (!window.vtaWallet) {
  window.vtaWallet = {
    login: (params) => legacy("login", () => call<LoginResult>("login", params)),
    loginDidcomm: (params) => legacy("loginDidcomm", () => call<LoginResult>("loginDidcomm", params)),
    approveSessionStepUp: (params) =>
      call<ApproveSessionStepUpResult>("approveSessionStepUp", params),
    apiGet: (params) => call<ApiGetResult>("apiGet", params),
    apiPost: (params) => call<ApiGetResult>("apiPost", params),
    mediatorStatus: () => call<MediatorStatusResult>("mediatorStatus", {}),
    signTrustTask: (params) => call<SignTrustTaskResult>("signTrustTask", params),
    proxyLogin: (params) => legacy("proxyLogin", () => call<VaultProxyLoginResultView>("proxyLogin", params)),
    walletProfile: (params) => call<WalletProfileResult>("walletProfile", params),
    vaultList: (params) => call<VaultListResultView>("vaultList", params),
    requestTask: (params) => call<Record<string, unknown>>("requestTask", params),
    approverIdentity: (params) => call<ApproverIdentityResult>("approverIdentity", params),
    approveStepUp: (params) => call<ApproverStatementResult>("approveStepUp", params),
    attestApprover: (params) => call<ApproverStatementResult>("attestApprover", params),
    approveDecision: (params) => call<ApproverStatementResult>("approveDecision", params),
    rooms: {
      list: (p) => call("rooms", { op: "list", hostDid: p.hostDid }),
      choose: (p) =>
        call("rooms", {
          op: "choose",
          hostDid: p.hostDid,
          ...(p.suggest !== undefined ? { suggest: p.suggest } : {}),
          ...(p.member !== undefined ? { member: p.member } : {}),
        }),
      forget: (p) => call("rooms", { op: "forget", hostDid: p.hostDid, roomId: p.roomId }),
      info: (p) => call("rooms", { op: "info", hostDid: p.hostDid, roomId: p.roomId }),
      browse: (p) => call("rooms", { ...p, op: "browse" }),
      read: (p) => call("rooms", { op: "read", hostDid: p.hostDid, roomId: p.roomId, key: p.key }),
      conversation: (p) => call("rooms", { op: "conversation", hostDid: p.hostDid, roomId: p.roomId }),
      putNote: (p) => call("rooms", { ...p, op: "putNote" }),
      putMessage: (p) =>
        call("rooms", {
          op: "putMessage",
          hostDid: p.hostDid,
          roomId: p.roomId,
          body: p.body,
          ...(p.replyTo !== undefined ? { replyTo: p.replyTo } : {}),
        }),
      react: (p) =>
        call("rooms", {
          op: "react",
          hostDid: p.hostDid,
          roomId: p.roomId,
          key: p.key,
          ...(p.version !== undefined ? { version: p.version } : {}),
          value: p.value,
        }),
      unreact: (p) => call("rooms", { op: "unreact", hostDid: p.hostDid, roomId: p.roomId, key: p.key, value: p.value }),
      watch: watchRoom,
      offers: (p) => call("rooms", { op: "offers", hostDid: p.hostDid }),
      acceptOffer: (p) =>
        call("rooms", {
          op: "acceptOffer",
          hostDid: p.hostDid,
          roomId: p.roomId,
          ...(p.member !== undefined ? { member: p.member } : {}),
        }),
      getFile: getRoomFile,
      putFile: putRoomFile,
    },
    directory: {
      publishCard: (p) =>
        call<PagePublishedCardView>("directory", {
          op: "publishCard",
          hostDid: p.hostDid,
          ...(p.member !== undefined ? { member: p.member } : {}),
        }),
      marks: (p) =>
        call<PageMarksView>("directory", {
          op: "marks",
          hostDid: p.hostDid,
          ...(p.member !== undefined ? { member: p.member } : {}),
        }),
      // Only the members the channel takes: anything else the page adds is
      // dropped here, and refused by the background if it got through.
      mark: (p) =>
        call<PageEntryMark>("directory", {
          op: "mark",
          hostDid: p.hostDid,
          entryId: p.entryId,
          ...(p.member !== undefined ? { member: p.member } : {}),
          ...(p.starred !== undefined ? { starred: p.starred } : {}),
          ...(p.petname !== undefined ? { petname: p.petname } : {}),
          ...(p.removePetname ? { removePetname: true as const } : {}),
          ...(p.lists !== undefined ? { lists: [...p.lists] } : {}),
        }),
      putList: (p) =>
        call<PageMarkList>("directory", {
          op: "putList",
          hostDid: p.hostDid,
          ...(p.member !== undefined ? { member: p.member } : {}),
          ...(p.listId !== undefined ? { listId: p.listId } : {}),
          ...(p.name !== undefined ? { name: p.name } : {}),
          ...(p.colour !== undefined ? { colour: p.colour } : {}),
        }),
      deleteList: (p) =>
        call<{ deleted: boolean }>("directory", {
          op: "deleteList",
          hostDid: p.hostDid,
          listId: p.listId,
          ...(p.member !== undefined ? { member: p.member } : {}),
        }),
      presentCredential: (p) =>
        call<PageVerifiedFieldsView>("directory", {
          op: "presentCredential",
          hostDid: p.hostDid,
          fields: Array.isArray(p.fields) ? [...p.fields] : p.fields,
          ...(p.member !== undefined ? { member: p.member } : {}),
        }),
    },
    notifications: {
      // Only the members the channel takes: anything else the page adds is
      // dropped here, and refused by the background if it got through.
      list: (p) =>
        call<PageNotificationsView>("notifications", {
          op: "list",
          hostDid: p.hostDid,
          ...(p.member !== undefined ? { member: p.member } : {}),
          ...(p.kinds !== undefined ? { kinds: Array.isArray(p.kinds) ? [...p.kinds] : p.kinds } : {}),
        }),
      answer: (p) =>
        call<PageInvitationAnswerView>("notifications", {
          op: "answer",
          hostDid: p.hostDid,
          recordId: p.recordId,
          accept: p.accept,
          ...(p.member !== undefined ? { member: p.member } : {}),
        }),
    },
    git: {
      linkAccount: (p) =>
        call<PageGitLinkView>("git", {
          op: "linkAccount",
          hostDid: p.hostDid,
          forge: p.forge,
          ...(p.member !== undefined ? { member: p.member } : {}),
        }),
      unlinkAccount: (p) =>
        call<PageGitUnlinkView>("git", {
          op: "unlinkAccount",
          hostDid: p.hostDid,
          forge: p.forge,
          ...(p.accountId !== undefined ? { accountId: p.accountId } : {}),
          ...(p.member !== undefined ? { member: p.member } : {}),
        }),
    },
    payments: {
      enrolApprover: (p) =>
        call<PagePaymentApproverResult>("payments", {
          op: "enrolApprover",
          hostDid: p.hostDid,
          ...(p.member !== undefined ? { member: p.member } : {}),
          ...(p.label !== undefined ? { label: p.label } : {}),
          ...(p.resume !== undefined ? { resume: p.resume } : {}),
        }),
    },
    elections: {
      list: (p) =>
        call<{ elections: PageElection[] }>("elections", {
          op: "list",
          hostDid: p.hostDid,
          ...(p.member !== undefined ? { member: p.member } : {}),
        }),
      show: (p) =>
        call<PageElectionView>("elections", {
          op: "show",
          hostDid: p.hostDid,
          electionId: p.electionId,
          ...(p.member !== undefined ? { member: p.member } : {}),
          ...(p.memberOf !== undefined ? { memberOf: p.memberOf } : {}),
        }),
      takeTicket: (p) =>
        call<PageTicketView>("elections", {
          op: "takeTicket",
          hostDid: p.hostDid,
          electionId: p.electionId,
          ...(p.member !== undefined ? { member: p.member } : {}),
          ...(p.memberOf !== undefined ? { memberOf: p.memberOf } : {}),
        }),
      takeTickets: (p) =>
        call<PageTicketsView>("elections", {
          op: "takeTickets",
          hostDid: p.hostDid,
          electionIds: p.electionIds,
          ...(p.member !== undefined ? { member: p.member } : {}),
        }),
      vote: (p) =>
        call<PageVoteView>("elections", {
          op: "vote",
          hostDid: p.hostDid,
          electionId: p.electionId,
          ...(p.member !== undefined ? { member: p.member } : {}),
          ...(p.memberOf !== undefined ? { memberOf: p.memberOf } : {}),
        }),
      checkVote: (p) =>
        call<PageCheckVoteView>("elections", {
          op: "checkVote",
          hostDid: p.hostDid,
          electionId: p.electionId,
          ...(p.member !== undefined ? { member: p.member } : {}),
          ...(p.memberOf !== undefined ? { memberOf: p.memberOf } : {}),
        }),
    },
  };
}
