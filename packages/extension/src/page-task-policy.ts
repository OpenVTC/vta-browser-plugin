// Which Trust Tasks a *web page* may ask the wallet to run.
//
// `window.vtaWallet.requestTask({ type, payload })` takes an arbitrary task URI
// from the page and returns the VTA's reply to it, behind one generic consent
// prompt:
//
//     send a "Persona Disclosure Preview" request to your VTA
//
// That prompt names the task. It does not name what would be disclosed, to
// whom, how linkable it would make the holder, or what the chosen renderer
// would drop — because at that point the wallet has not asked yet, and the
// prompt is the same sentence for every task there is.
//
// For most tasks that is the right trade: the VTA is the authority, its own
// policy engine answers `requireConsent` where a task needs more, and a
// per-signature dialog for everything trains people to click through. For the
// persona family it is not, and the reason is specific rather than a matter of
// degree.
//
// **A page is a verifier.** `persona/disclosure/preview` returns the holder's
// claim VALUES, and `requestTask` hands the VTA's reply straight back to the
// caller — so a site that got the holder past one vague prompt would receive
// their name, their address and their phone number, having shown them none of
// it. The task is documented as "signs nothing and sends nothing", and that is
// true of the VTA; it says nothing about a wallet that then gives the answer to
// a web page. `contact/*` is the same shape pointed at other people: the
// holder's record of what their peers disclosed to them.
//
// So the family is refused here, and the refusal names the route that exists
// instead. This is the same reasoning the bundle guards use for `admin/*` —
// origin trust is not capability trust — applied to a surface where the
// authority being borrowed is the holder's own identity.
//
// **`rooms/*` is the second family, for the same reason at three different
// strengths.** `rooms/keys/open` returns the PLAINTEXT of a sealed record —
// the room's whole design keeps that from the host, and handing it to a web
// page behind one prompt gives it away to a party with less standing than the
// host. `rooms/keys/list` is the room's membership seen from the holder's side,
// which on a `private` room is the single fact the tier exists to withhold.
// And `rooms/owner/*` mints credentials in the ROOM's name: a page that got an
// owner past one generic prompt could issue itself membership, or authority to
// admin the room, and the room would be right to honour it.
//
// The refusal is the family, not those three, because the boundary is "a page
// is not a member" rather than a judgement about particular verbs.
//
// That boundary stands. What a community's own portal gets instead (P7b) is
// `window.vtaWallet.rooms` (`room-page-background.ts`): the wallet fixes the
// verb and runs the flow, the page must be the portal its community's DID
// document names, it sees only rooms the member shared with it, and every write
// is confirmed. It never receives a task's reply as such.

/**
 * The task families a page may never drive directly, with what to say instead.
 *
 * A list rather than a chain of `if`s: a family added here needs a reason
 * written down beside it, and the reason is what the developer reads.
 */
const REFUSED: { prefix: string; why: string }[] = [
  {
    prefix: "https://trusttasks.org/spec/persona/",
    why:
      "The persona family carries the holder's own identity, and a generic task " +
      "prompt cannot tell them what a disclosure would reveal. Ask for a " +
      "disclosure through the wallet's disclosure flow, which shows the holder " +
      "exactly what would be sent, to whom, and what it would let you link — and " +
      "returns the presentation rather than the underlying values.",
  },
  {
    prefix: "https://trusttasks.org/spec/rooms/",
    why:
      "A data room is governed by credentials the room itself issued, and a page " +
      "holds none of them. Reading a record returns plaintext the room withholds " +
      "even from its host; listing keys discloses what the holder is a member of; " +
      "and the owner verbs mint credentials in the room's name, which is authority " +
      "to admit or promote. A community's own member portal uses the rooms a member " +
      "shares with it through window.vtaWallet.rooms, whose verbs are fixed, whose " +
      "flows run in the wallet, and whose every write the member confirms.",
  },
  // A community's offers of its rooms. Accepting one admits the member to a
  // room's encrypted group with a key package their agent mints, so a page
  // that got one signed through the generic prompt would have joined them to a
  // room on a "Sign <type>" line that says none of that. The portal asks
  // through `window.vtaWallet.rooms.acceptOffer`, whose window does.
  {
    prefix: "https://trusttasks.org/spec/vtc/rooms/offers/",
    why:
      "Accepting a community's offer of a room joins the member to it, and a generic prompt cannot say so. " +
      "A community's own member portal lists offers with window.vtaWallet.rooms.offers and asks to accept one " +
      "with window.vtaWallet.rooms.acceptOffer, which the member decides in the wallet's own window.",
  },
  // A community's record of the member's rooms. It says which of the community's
  // rooms this member is in, and the portal already reads it, as the member's
  // other surfaces do, through `window.vtaWallet.rooms.offers`.
  {
    prefix: "https://trusttasks.org/spec/vtc/rooms/memberships/",
    why:
      "The community's record of which of its rooms the member is in is read by the wallet, as the member. " +
      "A community's own member portal lists it with window.vtaWallet.rooms.offers.",
  },
  // The member's voter and vetter engine. `vote` and `vote-encrypted` take the
  // member's ballot in their payload, so a page that drove one would hold the
  // member's choices; `voter/register` asks for a ticket signed as the member;
  // `voter/read` signs as the member to the community. A community's own
  // portal asks through `window.vtaWallet.elections`, whose ballot is filled in
  // the wallet's own window and never reaches the page.
  {
    prefix: "https://trusttasks.org/spec/vta/pcs/",
    why:
      "The member's voting and vetting engine holds their tickets, their ballots and their hidden vetting, and a " +
      "generic prompt cannot say what a page would learn from them — a ballot in a page is a vote the page has " +
      "seen. A community's own member portal lists elections, takes a ticket and opens the wallet's ballot with " +
      "window.vtaWallet.elections.",
  },
  {
    prefix: "https://trusttasks.org/spec/vtc/elections/",
    why:
      "A community's elections are read, and tickets taken, by the member's own agent signing as them. A " +
      "community's own member portal uses window.vtaWallet.elections.",
  },
  // The member's held notifications (VTI-NTF-050). Each says that a party the
  // member belongs to, or a community it belongs to, told them something exists
  // — a list of them is a list of the member's relationships, which is exactly
  // what VTI-NTF-023 keeps from a sender. A deposit is the client's hand-over of
  // what it received for a persona, never a page's. A community's own portal
  // sees its own notified elections through window.vtaWallet.elections.
  {
    prefix: "https://trusttasks.org/spec/vta/notifications/",
    why:
      "Your held notifications say which communities and parties you belong to, and a generic prompt cannot say " +
      "what a page would learn from them. Read them in the wallet's console; a community's own member portal " +
      "sees the elections it notified you of with window.vtaWallet.elections.",
  },
  // A mediator's own operations surface (`@openvtc/pnm-core/mediator`). A page
  // routing one of these to an agent would be misaddressed anyway — they are
  // served by the relay, not the agent — but the refusal is about what they
  // disclose, and is the same whichever party answered: the traffic monitor is
  // a live feed of who this holder talks to, and the queue views say who has
  // not collected what.
  {
    prefix: "https://trusttasks.org/spec/messaging/",
    why:
      "The messaging family is the relay's operations surface: its queues, its " +
      "accounts and a live feed of whom the holder exchanges messages with. A page " +
      "has no use for any of it that the holder should be asked to approve; the " +
      "holder inspects their own relay from the wallet's console.",
  },
  // A member's directory card (`directory-page.ts`). Publishing it puts what
  // they show anyone beyond the community, signed by them: a page asks for
  // that through `window.vtaWallet.directory.publishCard`, which shows every
  // value first.
  {
    prefix: "https://trusttasks.org/spec/vtc/directory/",
    why:
      "The directory family reads and publishes the member's own card. Ask for " +
      "publication with window.vtaWallet.directory.publishCard, which shows the " +
      "member every value and that anyone will be able to read it before anything " +
      "is signed.",
  },
  // A presentation of one of the holder's credentials, signed as its subject,
  // to a verifier the caller names (`directory-page.ts`). A generic task prompt
  // cannot show what it discloses or to whom.
  {
    prefix: "https://trusttasks.org/spec/vault/credentials/present/",
    why:
      "vault/credentials/present has the agent sign a presentation of one of the " +
      "holder's credentials, as its subject, for a verifier the caller names. A page " +
      "cannot ask for one: to verify directory fields with a credential, use " +
      "window.vtaWallet.directory.presentCredential, which shows the member the " +
      "community and every claim it discloses first.",
  },
  // A Data Integrity proof made as one of the holder's DIDs over a document the
  // caller chose: a credential, a published card. A generic task prompt cannot
  // show what the holder would be asserting.
  {
    prefix: "https://trusttasks.org/spec/keys/sign-document/",
    why:
      "keys/sign-document makes a proof, as one of the holder's DIDs, over a " +
      "document the caller wrote, which every verifier will read as the holder's " +
      "own assertion. A page cannot ask for one: the wallet signs a document only " +
      "within a flow that shows the holder what it says, such as " +
      "window.vtaWallet.directory.publishCard.",
  },
];

/**
 * Why a page may not run `type_uri`, or `null` when it may.
 *
 * A string rather than a bool so the refusal can say what to do instead: a
 * developer who gets "not permitted" and no route writes a workaround, and the
 * workaround is usually worse than the thing that was refused.
 */
export function pageTaskRefusal(typeUri: string): string | null {
  const family = refusedFamily(typeUri);
  if (family) return family;
  if (isPageRequestable(typeUri)) return null;
  return (
    `${typeUri} cannot be requested by a page. A page may propose only the tasks the ` +
    `wallet lists as page-requestable (${PAGE_REQUESTABLE.map((p) => p.slice(SPEC.length)).join(", ")}); ` +
    `every other task runs through a wallet method that shows the holder what it does, ` +
    `or from the management console.`
  );
}

/** The refusal of a family no page surface may drive, or `null`. Shared by
 *  `requestTask` (above) and `signTrustTask` (`pageSignRefusal`). */
function refusedFamily(typeUri: string): string | null {
  const hit = REFUSED.find((r) => typeUri.startsWith(r.prefix));
  return hit ? `${typeUri} cannot be requested by a page. ${hit.why}` : null;
}

// ── What a page may *request* is a list of what is allowed ──────────────────
//
// `requestTask` used to refuse the families above and run everything else,
// behind one prompt that names the task and nothing it does. That made the
// list of refusals the whole of the boundary, and it was never complete: the
// agent serves `keys/export-secret`, `vta/seeds/*`, `vault/release`,
// `vault/sign-trust-task` (a persona's signature on any document — a sign-in
// at another relying party included), `acl/grant` and the rest of the operator
// surface, and a page could have any of them for one click. The CI guards that
// keep those URIs out of the bundles prove nothing here, because the page
// supplies the type string at run time.
//
// So the boundary is now the other way round: a page may propose only the
// tasks below, which are exactly what relying parties send today (the DID
// hosting service's UI and the reviewer demo). Adding one is a decision taken
// here, with a test, rather than the absence of one.

const SPEC = "https://trusttasks.org/spec/";

/** Task slugs (with trailing slash, version excluded) a page may propose. */
const PAGE_REQUESTABLE: readonly string[] = [
  `${SPEC}vta/webvh/dids/update/`,
  `${SPEC}vta/webs/dids/update/`,
  `${SPEC}vta/webvh/agent-name/enable/`,
  `${SPEC}vta/webvh/agent-name/disable/`,
  `${SPEC}auth/whoami/`,
];

const VERSION = /^\d+\.\d+$/;

/** Whether `typeUri` is exactly `<an allowed slug>/<MAJOR>.<MINOR>`. Nothing
 *  may follow the version: a suffix would be a different task URI. */
export function isPageRequestable(typeUri: string): boolean {
  return PAGE_REQUESTABLE.some(
    (slug) => typeUri.startsWith(slug) && VERSION.test(typeUri.slice(slug.length)),
  );
}

// ── Material: refused on every path, the console's included ─────────────────
//
// These return key material, or the means to export it: the holder cannot
// revoke what they hand over, and no surface of this extension should be able
// to ask for it (docs/invariants/key-material.md). The CI greps keep the URIs
// out of the bundles; this keeps a type string that arrives at run time — from
// a page or from an extension page — from reaching the agent. The offscreen
// document checks it before it mints any request (`doRequestTask`).
//
// `rooms/keys/file-key` is refused there too, but not listed here: this module
// is bundled into `background.js`, where CI forbids that slug. See
// `offscreen-task-policy.ts`.

export const MATERIAL_TASK_PREFIXES: readonly string[] = [
  `${SPEC}vta/seeds/`,
  `${SPEC}vta/attestation/mnemonic-export/`,
  `${SPEC}vta/backup/`,
  `${SPEC}vta/contexts/secrets/`,
  `${SPEC}keys/export-secret/`,
  `${SPEC}keys/set-exportability/`,
];

/** Why no extension surface may run `typeUri`, or `null`. */
export function materialTaskRefusal(typeUri: string): string | null {
  return MATERIAL_TASK_PREFIXES.some((p) => typeUri.startsWith(p))
    ? `${typeUri} returns key material, and no part of this wallet asks for it. Use the CLI.`
    : null;
}

// ── What a page may ask the wallet to *sign* ────────────────────────────────
//
// `window.vtaWallet.signTrustTask({ envelope })` signs a page-built document
// with the holder key, for `proofPurpose: authentication` — the holder's own
// request to a relying party. A relying party that binds proofs to key roles
// accepts that as the holder speaking, so a signature a page obtains is a
// request the holder has made. The per-call prompt names the task type and the
// recipient; this refuses the shapes no prompt could make safe:
//
// - **No recipient.** An unaddressed signature is good at every party that
//   accepts the holder's key; the recipient is what binds it to one audience.
// - **The holder's own agent.** A page drives the agent through `requestTask`,
//   where the agent's policy engine and the refusals above apply. A signed
//   document addressed straight to the agent would step around both.
// - **Approvals.** A step-up approve-request or approve-response is only ever
//   built by the wallet's own step-up ceremony, after it has verified the
//   relying party's signed request and asked the human on its verified reason.
// - **A sign-in.** An `auth/authenticate` document is a login, and from 0.2 it
//   can bind a page-held session key that then acts as the holder for the
//   whole session. A login goes through `login()`, whose prompt says so and is
//   never skipped for a session key. Signed here, it would get the generic
//   "Sign <type>" prompt instead, which says neither.
// - **The families a page may not request** (above), for the same reasons.

const APPROVAL_PREFIX = "https://trusttasks.org/spec/auth/step-up/approve-";
const AUTHENTICATE_PREFIX = "https://trusttasks.org/spec/auth/authenticate/";
const TASK_CONSENT_PREFIX = "https://trusttasks.org/spec/task-consent/";

/**
 * Whether `type` names the slug family `family` (e.g. `task-consent/`) under
 * any authority and in any letter case: the path form `…/spec/<family>…` or
 * the URN form `…:spec:<family with ':'>…`. Read only to refuse, so it reads
 * wide: an approval spelled `HTTPS://TRUSTTASKS.ORG/…`, under a private
 * authority or as a URN never reaches the generic holder-key prompt.
 */
function namesFamily(type: string, family: string): boolean {
  const t = type.toLowerCase();
  return t.includes(`/spec/${family}`) || t.includes(`:spec:${family.replace(/\//g, ":")}`);
}

/**
 * Why a page may not have the wallet sign `envelope`, or `null` when it may.
 * `ownAgentDid` is the active connection's agent DID.
 */
export function pageSignRefusal(envelope: unknown, ownAgentDid: string): string | null {
  if (!envelope || typeof envelope !== "object" || Array.isArray(envelope)) {
    return "signTrustTask needs a Trust Task document to sign.";
  }
  const { type, recipient } = envelope as { type?: unknown; recipient?: unknown };
  if (typeof type !== "string" || type === "") {
    return "signTrustTask needs a document with a type.";
  }
  if (typeof recipient !== "string" || recipient === "") {
    return `${type} names no recipient. A page-signed document must be addressed to the party it is for, or the signature is good at any party that accepts the holder's key.`;
  }
  if (recipient === ownAgentDid) {
    return `${type} is addressed to the holder's own agent. A page asks the agent through requestTask, where the agent's policy applies; the wallet does not sign documents to it on a page's behalf.`;
  }
  if (type.startsWith(APPROVAL_PREFIX) || namesFamily(type, "auth/step-up/approve-")) {
    return `${type} cannot be signed for a page. A step-up approval is built only by the wallet's step-up flow (approveSessionStepUp), which verifies the relying party's request and asks the holder first.`;
  }
  if (type.startsWith(AUTHENTICATE_PREFIX) || namesFamily(type, "auth/authenticate/")) {
    return `${type} cannot be signed for a page. A sign-in, and any session key it binds, goes through login(), whose prompt tells the holder what the site will be able to do.`;
  }
  if (type.startsWith(TASK_CONSENT_PREFIX) || namesFamily(type, "task-consent/")) {
    return `${type} cannot be signed for a page. A decision on a gated action is signed only with approverSigned evidence from approveDecision, whose prompt shows the action and the decision.`;
  }
  return materialTaskRefusal(type) ?? refusedFamily(type);
}

// ── Which relying party a page may have the holder key used for ─────────────
//
// `pageSignRefusal` requires a recipient, but any recipient: a page the user
// approved could still get a signature addressed to a *different* relying
// party, and present it there as the holder's own request. A step-up has the
// same shape — the page names the RP DID, so an approved page could otherwise
// steer an aal2 approval at a party the human never signed in to from it.
//
// The binding already exists. A login pins the browser-attested origin to the
// RP DID the human approved (`origin-pin.ts`, M5). Both page paths are held to
// that pin:
//
// - `signTrustTask` signs only a document whose `recipient` is the pinned RP
//   DID for the requesting origin.
// - `approveSessionStepUp` answers only an approve-request for the pinned RP
//   DID (and the offscreen then checks the request is signed by it). The
//   wallet sends nothing anywhere for a step-up, so no base URL is involved.
// - No pin means no signature and no step-up. Neither path pins on first use:
//   the only place a pin is seeded is a login the human approved, so the rule
//   stays login's rule — the human confirms the origin ↔ RP pairing once, on the
//   prompt that exists to show it.
//
// The pin is looked up by exact origin. A subdomain, a lookalike host, or the
// same host on another scheme or port is a different origin, and has no pin.

/** What a page's origin is pinned to (mirrors `OriginPin` in `origin-pin.ts`,
 *  restated here so this module stays free of `chrome.*`). */
export interface PageRpPin {
  rpDid: string;
  baseUrl?: string;
}

/**
 * A base URL in the one spelling pins are compared in: scheme, host and port as
 * the URL parser canonicalizes them, and the path without trailing slashes.
 * `null` for anything that is not a plain http(s) base — credentials, a query
 * or a fragment have no place in one, and a comparison that ignored them would
 * be comparing something other than where the request goes.
 */
export function normalizeBaseUrl(raw: string): string | null {
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    return null;
  }
  if (u.protocol !== "https:" && u.protocol !== "http:") return null;
  if (u.username || u.password || u.search || u.hash) return null;
  return `${u.origin}${u.pathname.replace(/\/+$/, "")}`;
}

function unpinned(origin: string, what: string): string {
  return (
    `${origin} has no relying party pinned, so the wallet will not ${what} for it. ` +
    `Sign in from this site first: the login prompt is where the site's relying party ` +
    `is shown and confirmed, and it pins that pairing.`
  );
}

/**
 * Why the page at `origin` may not have a document addressed to `recipient`
 * signed, or `null` when it may. `pin` is `readOriginPin(origin)`.
 */
export function pageSignBindingRefusal(
  origin: string,
  pin: PageRpPin | undefined,
  recipient: string,
): string | null {
  if (!pin) return unpinned(origin, "sign documents");
  if (recipient !== pin.rpDid) {
    return (
      `The document is addressed to ${recipient}, but ${origin} is pinned to the relying ` +
      `party ${pin.rpDid}. A page can only have documents signed for the relying party it ` +
      `was signed in to.`
    );
  }
  return null;
}

/**
 * Why the page at `origin` may not have a session step-up approved for
 * `rpDid`, or `null` when it may. `pin` is `readOriginPin(origin)`.
 */
export function pageStepUpBindingRefusal(
  origin: string,
  pin: PageRpPin | undefined,
  rpDid: unknown,
): string | null {
  if (typeof rpDid !== "string" || !rpDid.startsWith("did:")) {
    return "A step-up approval needs the relying party's DID as rpDid.";
  }
  if (!pin) return unpinned(origin, "step up a session");
  if (rpDid !== pin.rpDid) {
    return (
      `Step-up names the relying party ${rpDid}, but ${origin} is pinned to ` +
      `${pin.rpDid}. A page can only step up its session at the relying party it was ` +
      `signed in to.`
    );
  }
  return null;
}

/**
 * The executors whose approve-request a page's session step-up may be signed
 * by: the wallet's `enrolled` set, plus the relying party this origin was
 * pinned to by an approved sign-in — but only when that is the `rpDid` the
 * step-up names.
 *
 * Signing in already enrolled that RP for this purpose: the login prompt is
 * where the human saw and confirmed the RP DID, and the pin records it. An
 * RP step-up is that same RP asking the holder to approve elevating *its own*
 * session — the approve-request must be signed by `rpDid`, and the
 * approve-response is addressed to it and bound to its single-use challenge —
 * so requiring the operator to also list the RP under "Enrolled executor
 * DIDs" added no protection, only a refusal the human could not act on.
 *
 * Only this flow widens. Executor-initiated pushes (task consent, disclosure
 * step-up) arrive unsolicited from no origin and keep the enrolled set alone.
 */
export function rpStepUpExecutorDids(
  enrolled: readonly string[],
  pinnedRpDid: string | undefined,
  rpDid: unknown,
): string[] {
  const set = new Set(enrolled);
  if (pinnedRpDid && pinnedRpDid === rpDid) set.add(pinnedRpDid);
  return [...set];
}
