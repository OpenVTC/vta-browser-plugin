// A page's `window.vtaWallet.elections.*` — the background's half.
//
// A community's portal lists and shows its elections and asks the wallet to
// take the member's ticket or to vote (VTI-VOT-020 – 053). The portal is the
// community's own code and knows who is signed in, and the community is never
// trusted to learn how anyone voted or to link a ticket to a cast
// (verifiable-trust-infrastructure `community-voting-threat-model.md`). So:
//
// - **A ballot is filled in only in the wallet's own window.** The page gets
//   no choice, no cast, no receipt — and, from `vote`, not even whether a vote
//   was cast: only that the member answered the wallet's window, and whether a
//   ticket had to be taken first (which the community knows anyway). The same
//   window stays open and shows the cast step by step until the ballot box's
//   receipt is kept (`CastProgress`), and this wallet remembers that the member
//   voted — when, and how the ballot box answered, never a choice — so the next
//   ballot window can say so. The page is never told either.
// - **The cast never passes the community.** The member's VTA builds and signs
//   it under a key made for that cast alone, and the wallet posts it to the
//   ballot box's HTTPS door after a random pause (`elections-page-offscreen.ts`).
// - **Ticket and vote are apart in time.** The community knows when it issued a
//   ticket and the ballot box when a cast arrived; a vote asked for with no
//   ticket held takes the ticket and stops, and a ballot window opened soon
//   after a ticket says so.
//
// - **A vote is checked in the wallet's window, too** (`checkVote`, VTI-VOT-053).
//   After close the member's VTA lists the receipts it keeps, the wallet asks
//   the ballot box for each cast's inclusion proof in the head the community
//   kept at close — read from `show`, or from the tombstone once the election's
//   board is deleted — and the VTA checks each. The page hears nothing: not the
//   answer, not whether the member voted, not even a failure.
//
// Every call passes these, in this order, before the member's agent is asked
// anything:
//
//   1. **The call is well formed** (`electionsPageParamsRefusal`).
//   2. **The page is the community's portal**: its browser-attested origin is
//      the origin of `hostDid`'s verified `SignInPortal`, and the wallet may
//      reach the community's endpoint.
//   3. **The member is the wallet's**: one of the identities the member signs
//      in with at this community, never one the page names that the wallet
//      does not hold.
//   4. For a ticket or a vote, **the person decides** in the wallet's window. A
//      closed window is a refusal.
//      `takeTickets` asks once for several elections, in one window that
//      lists each, and then asks the community for each ticket in a request of
//      its own, a random pause apart (`TICKET_SPACING_MS`), so the requests do
//      not arrive as one burst (VTI-BRD-034).
//   5. **A membership credential is presented only once the person chose to**
//      (VTI-VOT-016, VTI-VOT-090). Under a credential roll the ticket claim
//      presents the member's credential for the roll's `memberOf`, and the
//      ticket window says so first. An election put to the members of a party
//      that is itself a member of the community is shown to nobody else
//      (VTI-VOT-015): the wallet reads it without presenting first, and only
//      when the community answers `electionUnknown` and the page named the
//      party (`memberOf`) does it ask, in its own window, whether to present
//      the member's credential issued by exactly that party. The choice is
//      remembered for that election (`disclosedFor`), since the community has
//      then learnt the membership already.
//
// Written against injected dependencies, not `chrome.*`, so the gates are
// tested as they run.

import {
  ballotRefusal,
  castDelayMs,
  hasDidCharacters,
  rollCredentialOf,
  shownText,
  type ElectionBallot,
  type ElectionManifest,
  type ElectionShown,
  type RollCredential,
} from "@openvtc/pnm-core/vtc";
import type { NotifiedElection } from "@openvtc/pnm-core/notifications";

import type {
  ElectionReadAs,
  ElectionsPageOp,
  NotifiedElectionOutcome,
  OffscreenElectionsPageOp,
  OffscreenElectionsPageResponse,
  PageElection,
  PageElectionQuestion,
  PageElectionView,
  PageNotifiedElection,
  PageBatchTicket,
  PageTicketView,
  PageTicketsView,
  PageVoteView,
  PageCheckVoteView,
  RuntimeElectionsPageResponse,
  RuntimeNotifiedElectionResponse,
  UncheckedReceipt,
} from "./bridge-protocol.js";
import { PageRefusal, forwardedCode, pageErrorCode, pageFailure, type PageErrorCode } from "./page-error.js";
import { dayOf, outcomeToKeep, type RememberedVote } from "./remembered-votes.js";

/** `chrome.storage.session` key prefix for an election window's view. */
export const ELECTION_CONSENT_PREFIX = "election-consent:";

/** `chrome.storage.session` key prefix for a ballot window's cast progress
 *  (`CastProgress`), written by the background as each step starts and ends. */
export const ELECTION_PROGRESS_PREFIX = "election-progress:";

/** A ballot window opened sooner than this after its ticket was taken says so:
 *  the community and the ballot box could pair the two by time. */
export const TICKET_TO_VOTE_GAP_MS = 60 * 60 * 1000;

/** The most elections one `takeTickets` call names. A board of a few dozen
 *  ideas fits; a page asking for more asks again. */
export const MAX_BATCH_TICKETS = 50;

/** The random pause between two ticket requests of one `takeTickets`, so the
 *  community does not receive them as one burst: `[min, max)` milliseconds. */
export const TICKET_SPACING_MS: readonly [number, number] = [1_000, 6_000];

/** The steps of a cast, in order, as the ballot window shows them. */
export const CAST_STEPS = ["check", "seal", "wait", "send", "receipt"] as const;
export type CastStep = (typeof CAST_STEPS)[number];

/** How far a cast has got. `wait` carries the pause's end, so the window counts
 *  it down and moves on to `send` when it is over: the post follows the pause
 *  inside one offscreen call. */
export type CastProgress =
  | { phase: "running"; step: CastStep; waitMs?: number; waitUntil?: number }
  | { phase: "done"; at: number; status: string; leafIndex?: number; receiptNotChecked?: string; receiptRefused?: RefusedReceipt }
  /** `unsure`: the vote may have reached the ballot box all the same.
   *  `again`: it did not, and voting again can work. */
  | { phase: "failed"; step: CastStep; error: string; unsure?: true; again?: true };

/** A receipt the agent did not accept. Nobody else keeps it, so the window offers it for saving. */
export interface RefusedReceipt {
  /** The agent's words. */
  said: string;
  receipt: Record<string, unknown>;
}

/** What the person is shown in the wallet's window. */
export type ElectionConsentView =
  | {
      /** Take the member's ticket. `fromVote`: they asked to vote and hold none yet. */
      kind: "ticket";
      origin: string;
      communityName: string;
      member: string;
      election: PageElectionView;
      fromVote: boolean;
      /** Under a credential roll: the party whose membership credential the
       *  claim presents. The window says so before the member decides. */
      presents?: RollCredential;
    }
  | {
      /** Take the member's tickets for several elections at once. Each one is
       *  listed with what claiming it presents, if anything. */
      kind: "tickets";
      origin: string;
      communityName: string;
      member: string;
      elections: { election: PageElectionView; presents?: RollCredential }[];
      /** Elections asked for that are put to a party whose credential the
       *  member does not hold. Shown, not offered: the window opens for them
       *  too, so the page cannot tell them apart by whether it did. */
      notEligible?: { election: PageElectionView; presents: RollCredential }[];
    }
  | {
      /** Present the member's membership credential issued by `memberOf` just
       *  to read an election the community shows only to that party's members
       *  (VTI-VOT-015, VTI-VOT-016). Asked before anything is presented. */
      kind: "disclose";
      origin: string;
      communityName: string;
      member: string;
      electionId: string;
      memberOf: string;
      /** The member holds no credential issued by `memberOf`: the window says
       *  so and offers only Close. It opens anyway, and the page is answered as
       *  for a Cancel, so whether a window opened tells it nothing. */
      notHeld?: true;
    }
  | {
      /** Fill in the ballot. The manifest and its digest are what the ballot binds to. */
      kind: "ballot";
      origin: string;
      communityName: string;
      member: string;
      election: PageElectionView;
      manifest: ElectionManifest;
      manifestDigest: string;
      /** The ballot box's HTTPS origin: where the wallet sends the cast. */
      boxOrigin: string;
      /** The wallet holds no host permission for `boxOrigin` yet: the window asks first. */
      needsReach: boolean;
      /** When this wallet took the ticket, if it did so recently. */
      ticketTakenAt?: number;
      /** The vote this wallet remembers casting in this election, if any. */
      voted?: RememberedVote;
      /** Whether a new vote would replace it: the election allows it, and voting is open. */
      canRevote: boolean;
      /** The wallet is sending a vote in this election now: no other one is taken. */
      sending?: true;
    }
  | {
      /** A vote checked after close against the head the community kept
       *  (VTI-VOT-053). Never seen by the page. */
      kind: "check";
      communityName: string;
      electionTitle: string;
      outcome: VoteCheckOutcome;
    }
  | {
      /** How a vote went, when its ballot window was closed before the end:
       *  only a failure is shown this way (a vote that went in is remembered,
       *  and the next ballot window says so). Never seen by the page. */
      kind: "cast";
      communityName: string;
      electionTitle: string;
      outcome: { ok: true; status: string; leafIndex?: number } | { ok: false; error: string; unsure?: true; again?: true; receiptRefused?: RefusedReceipt };
    };

/** What checking a vote after close came to. `none`: the member's agent keeps
 *  no receipt for the election — no vote was cast through it, or it swept the
 *  receipts (30 days after close). `deleted`: the head came from the
 *  tombstone of a deleted board. A `notIncluded` receipt is a vote the ballot
 *  box admitted and the head the community kept omits. */
export type VoteCheckOutcome =
  | { ok: true; none: true }
  | {
      ok: true;
      none?: false;
      deleted: boolean;
      treeSize: number;
      /** When the ballot box dated the head, in milliseconds. */
      takenAt: number;
      /** Voting was closed early, and the head is from before the manifest's time. */
      closedEarly?: true;
      /** Nothing shows that this is the last head of the board. */
      untold?: true;
      receipts: { leafIndex: number; status: string }[];
      unchecked?: UncheckedReceipt[];
      /** Neither this wallet nor the agent says which election the vote was cast
       *  in, so nothing says that the community still shows the same one. */
      notHeld?: true;
    }
  | { ok: false; error: string };

/** The active VTA connection, as the background reads it. */
export interface ActiveVta {
  vtaDid: string;
  restBaseUrl?: string;
}

export interface ElectionsPageDeps {
  /** The agent that answers `origin`: the one its sign-in went through, else
   *  the active one. Omitted for a wallet surface with no page behind it. */
  active(origin?: string): Promise<{ ok: true; vta: ActiveVta } | { ok: false; error: string; code?: PageErrorCode }>;
  offscreen(vta: ActiveVta, op: OffscreenElectionsPageOp): Promise<OffscreenElectionsPageResponse>;
  /** Whether the wallet holds a host permission for `url`'s origin. */
  canReach(url: string): Promise<boolean>;
  /** Raise a window and wait for its decision. A closed window is a denial.
   *  `window` names the window, for `progress`; it may still be open. */
  prompt(view: ElectionConsentView): Promise<{ approved: boolean; ballot?: unknown; window?: string }>;
  /** Show a ballot window how its cast is going. `false` once the window is
   *  gone: the cast goes on regardless. */
  progress(window: string, state: CastProgress): Promise<boolean>;
  /** When this wallet last took the ticket for `key`, if it remembers. */
  ticketTakenAt(key: string): Promise<number | undefined>;
  rememberTicket(key: string, at: number): Promise<void>;
  /** The vote this wallet cast for `key`, if it remembers one. */
  votedAt(key: string): Promise<RememberedVote | undefined>;
  rememberVote(key: string, vote: RememberedVote): Promise<void>;
  forgetVote(key: string): Promise<void>;
  /** The party the member chose to present their membership of to read the
   *  election `key` names, if they did (step 5 above). */
  disclosedFor(key: string): Promise<string | undefined>;
  rememberDisclosure(key: string, memberOf: string): Promise<void>;
  /** The pause between two ticket requests of one `takeTickets`; defaults to
   *  a random time within `TICKET_SPACING_MS`. */
  ticketSpacingMs?(): number;
  /** Wait `ms`; defaults to a timer. Tests pass one that returns at once. */
  sleep?(ms: number): Promise<void>;
  /** The pause before a cast is posted, or a check asks the ballot box; defaults to `castDelayMs()`. */
  castDelayMs?(): number;
  /** Keep the background running until `work` has ended (`keep-awake.ts`). */
  awake<T>(work: Promise<T>): Promise<T>;
  now(): number;
}

/** The failures after which a vote is not in the ballot box: it was not sent, or
 *  the ballot box says that it did not take it. After any other it may be. */
const NOT_TAKEN: ReadonlySet<string> = new Set([
  "voteNotSent",
  "ballotBoxMoved",
  "notOpen",
  "electionUnknown",
  "castInvalid",
  "classMismatch",
  "wrongLevel",
  "ballotInvalid",
  "manifestMismatch",
]);

/** The refusals another vote would meet too: the window does not offer one. */
const NO_USE_AGAIN: ReadonlySet<string> = new Set([
  "alreadyVoted",
  "voteUnderWay",
  "notOpen",
  "electionUnknown",
  "castInvalid",
  "classMismatch",
  "wrongLevel",
  "manifestMismatch",
]);

const ELECTION_ID = /^[A-Za-z0-9._-]{1,128}$/;

/** Why `raw` is not a call this channel serves, or `null`. Members other than
 *  those named are refused, so nothing extra reaches the work. */
export function electionsPageParamsRefusal(raw: unknown): string | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return "the call must be an object";
  const p = raw as Record<string, unknown>;
  const allowed =
    p.op === "list"
      ? ["op", "hostDid", "member"]
      : p.op === "takeTickets"
        ? ["op", "hostDid", "electionIds", "member"]
        : p.op === "show" || p.op === "takeTicket" || p.op === "vote" || p.op === "checkVote"
          ? ["op", "hostDid", "electionId", "member", "memberOf"]
          : null;
  if (!allowed) return "unknown elections operation";
  for (const k of Object.keys(p)) {
    if (!allowed.includes(k)) return `${String(p.op)} takes no \`${k}\``;
  }
  if (!hasDidCharacters(p.hostDid)) return "hostDid must be a DID";
  if (p.op === "takeTickets") {
    const ids = p.electionIds;
    if (!Array.isArray(ids) || ids.length === 0 || ids.length > MAX_BATCH_TICKETS) {
      return `electionIds must list 1 to ${MAX_BATCH_TICKETS} elections`;
    }
    if (!ids.every((id) => typeof id === "string" && ELECTION_ID.test(id))) {
      return "electionIds must be election identifiers";
    }
    if (new Set(ids).size !== ids.length) return "electionIds must not repeat an election";
  } else if (p.op !== "list" && (typeof p.electionId !== "string" || !ELECTION_ID.test(p.electionId))) {
    return "electionId must be an election identifier";
  }
  if (p.member !== undefined && !hasDidCharacters(p.member)) return "member must be a DID";
  if (p.memberOf !== undefined && !hasDidCharacters(p.memberOf)) return "memberOf must be a DID";
  return null;
}

/** An election as the page may show it: what is asked and how it is run — not
 *  the voting parameters, the trustees' ceremony or the board's checkpoints. */
export function pageElectionViewOf(shown: ElectionShown): PageElectionView {
  const m = shown.manifest;
  const d = shown.disclosure;
  const roll = rollCredentialOf(shown);
  const questions: PageElectionQuestion[] = m.questions.map((q) => {
    const base = {
      key: q.key,
      type: q.type,
      ...(q.text !== undefined ? { text: q.text } : {}),
      optional: q.optional,
      options: q.type === "text" ? [] : q.options.map((o) => ({ key: o.key, ...(o.label !== undefined ? { label: o.label } : {}) })),
    };
    switch (q.type) {
      case "choice":
        return { ...base, minSelections: q.minSelections, maxSelections: q.maxSelections };
      case "ranking":
        return { ...base, partial: q.partial };
      case "score":
        return { ...base, min: q.min, max: q.max };
      default:
        return { ...base, maxLength: q.maxLength };
    }
  });
  return {
    electionId: m.electionId,
    ...(named(m.title) ? { title: m.title } : {}),
    ...(m.description !== undefined ? { description: m.description } : {}),
    state: shown.state,
    secrecy: m.secrecy,
    registrationOpensAt: m.registrationOpensAt,
    votingOpensAt: m.votingOpensAt,
    votingClosesAt: m.votingClosesAt,
    binding: m.binding,
    questions,
    disclosure: {
      ballotBox: d.ballotBox,
      ballotBoxOperator: d.ballotBoxOperator,
      sameOperator: d.sameOperator,
      boardVisibility: m.board.visibility,
      revote: m.revote,
      auditors: [...d.auditors],
      ...(roll ? { rollCredential: roll } : {}),
    },
    ...(typeof m.textReleaseThreshold === "number" ? { textReleaseThreshold: m.textReleaseThreshold } : {}),
    ...(shown.ticketsIssued !== undefined ? { ticketsIssued: shown.ticketsIssued } : {}),
    ...(shown.certified ? { certified: { certifiedAt: shown.certified.certifiedAt, result: shown.certified.result } } : {}),
  };
}

/** A title worth showing. The console's manifest builder starts from `title: ""`, and an
 *  empty title would leave the member nothing to recognise the election by; with none, the
 *  page and the wallet's windows name it by its id. */
function named(title: unknown): title is string {
  return typeof title === "string" && shownText(title, 1) !== "";
}

/** What an election is called in the wallet's own windows: its title, or its id
 *  said to be only that. */
export function electionName(e: { electionId: string; title?: string }): string {
  return named(e.title) ? e.title : `election ${e.electionId} (it has no title)`;
}

function pageElectionOf(e: Record<string, unknown>): PageElection {
  return {
    electionId: String(e.electionId),
    ...(named(e.title) ? { title: e.title } : {}),
    state: String(e.state),
    votingOpensAt: String(e.votingOpensAt),
    votingClosesAt: String(e.votingClosesAt),
    binding: e.binding === true,
    ticketHeld: e.ticketHeld === true,
  };
}

/** A random pause within `TICKET_SPACING_MS`, from the platform's CSPRNG so a
 *  community cannot predict it. */
export function defaultTicketSpacingMs(): number {
  const [min, max] = TICKET_SPACING_MS;
  const r = crypto.getRandomValues(new Uint32Array(1))[0]! / 2 ** 32;
  return Math.floor(min + r * (max - min));
}

/** Where a ticket's time is remembered: per member, community and election. */
export function ticketKey(hostDid: string, member: string, electionId: string): string {
  return `${hostDid}\n${member}\n${electionId}`;
}

/** How long a community's resolved portal is trusted before it is resolved again. */
const PORTAL_CACHE_MS = 5 * 60 * 1000;

/** A refusal of this channel, always with its page code (`page-error.ts`). */
class ElectionsPageRefusal extends PageRefusal {}

/** An election as read, and how it was read: `readAs` when the read presented
 *  the member's membership credential, so the reads that follow do too. */
interface Read {
  shown: ElectionShown;
  readAs?: ElectionReadAs;
}

interface Identity {
  did: string;
  communityName: string;
}

export class ElectionsPageGates {
  private readonly portals = new Map<string, { portalOrigin: string; endpoint: string; at: number }>();
  /** Casts under way, so the background's work outlives the page's call (tests await it). */
  readonly casting = new Set<Promise<void>>();
  /** The elections a vote is being sent in now, by `ticketKey`. */
  private readonly sending = new Set<string>();

  constructor(private readonly deps: ElectionsPageDeps) {}

  private async offscreen(vta: ActiveVta, op: OffscreenElectionsPageOp): Promise<unknown> {
    const res = await this.deps.offscreen(vta, op);
    if (!res.ok) throw new ElectionsPageRefusal(res.error, forwardedCode(res.code));
    return res.result;
  }

  private async portal(vta: ActiveVta, hostDid: string): Promise<{ portalOrigin: string; endpoint: string }> {
    const now = this.deps.now();
    const hit = this.portals.get(hostDid);
    if (hit && now - hit.at < PORTAL_CACHE_MS) return hit;
    const got = (await this.offscreen(vta, { op: "portal", hostDid })) as { portalOrigin: string; endpoint: string };
    this.portals.set(hostDid, { ...got, at: now });
    return got;
  }

  /** One `elections.*` call from a page at `origin` (browser-attested). */
  async handle(origin: string, raw: unknown): Promise<RuntimeElectionsPageResponse> {
    try {
      const malformed = electionsPageParamsRefusal(raw);
      if (malformed) return { ok: false, error: malformed, code: "invalidCall" };
      const p = raw as ElectionsPageOp;
      const { vta, who } = await this.gate(origin, p);
      switch (p.op) {
        case "list":
          return { ok: true, result: await this.list(vta, p.hostDid, who) };
        case "show":
          return { ok: true, result: pageElectionViewOf((await this.show(origin, vta, p.hostDid, who, p.electionId, p.memberOf)).shown) };
        case "takeTicket":
          return { ok: true, result: await this.takeTicket(origin, vta, p.hostDid, who, p.electionId, false, p.memberOf) };
        case "takeTickets":
          return { ok: true, result: await this.takeTickets(origin, vta, p.hostDid, who, p.electionIds) };
        case "vote":
          return { ok: true, result: await this.vote(origin, vta, p.hostDid, who, p.electionId, p.memberOf) };
        case "checkVote":
          return { ok: true, result: await this.checkVote(vta, p.hostDid, who, p.electionId) };
      }
    } catch (e) {
      return pageFailure(e);
    }
  }

  /** Gates 2 and 3: the page is the portal, and the identity is the wallet's. */
  private async gate(origin: string, p: ElectionsPageOp): Promise<{ vta: ActiveVta; who: Identity }> {
    const active = await this.deps.active(origin);
    if (!active.ok) throw new ElectionsPageRefusal(active.error, active.code ?? "notConnected");
    const vta = active.vta;
    const { portalOrigin, endpoint } = await this.portal(vta, p.hostDid);
    if (origin !== portalOrigin) {
      throw new ElectionsPageRefusal(
        `${origin} is not ${p.hostDid}'s portal: its DID document names ${portalOrigin}. ` +
          `A page can reach a member's elections only from the portal the community's own DID document names.`,
        "originNotPermitted",
      );
    }
    if (!(await this.deps.canReach(endpoint))) {
      throw new ElectionsPageRefusal(
        `The wallet may not reach ${new URL(endpoint).origin} yet. Allow it from the wallet's popup, then try again.`,
        "hostPermissionRequired",
      );
    }
    const members = ((await this.offscreen(vta, { op: "members", hostDid: p.hostDid })) as Identity[]).filter(
      (m) => m.did !== p.hostDid,
    );
    let who: Identity | undefined;
    if (p.member !== undefined) {
      who = members.find((m) => m.did === p.member);
      if (!who) throw new ElectionsPageRefusal("The wallet holds no such identity for this community.", "identityUnknown");
    } else if (members.length === 1) {
      who = members[0]!;
    } else {
      throw members.length === 0
        ? new ElectionsPageRefusal("The wallet holds no identity you use at this community.", "identityUnknown")
        : new ElectionsPageRefusal(
            "You use more than one identity at this community: sign in with the one to vote as.",
            "identityAmbiguous",
          );
    }
    return { vta, who };
  }

  private async listed(vta: ActiveVta, hostDid: string, who: Identity): Promise<PageElection[]> {
    const listed = (await this.offscreen(vta, { op: "list", hostDid, member: who.did })) as { elections?: unknown[] };
    return (listed.elections ?? []).map((e) => pageElectionOf(e as Record<string, unknown>));
  }

  /** The elections of this community the member's agent holds a notification
   *  of, in the context of the identity they use here (VTI-NTF-063). */
  private async notified(vta: ActiveVta, hostDid: string, who: Identity): Promise<NotifiedElection[]> {
    return (await this.offscreen(vta, { op: "notified", hostDid, member: who.did })) as NotifiedElection[];
  }

  /**
   * The member's elections here: both those the community's list shows them
   * and those their agent holds a notification of (VTI-NTF-063). A notified
   * one is shown only as notified — its identifier, the party it is put to and
   * its period — until the member opens it; one the list also shows is not
   * repeated.
   */
  private async list(
    vta: ActiveVta,
    hostDid: string,
    who: Identity,
  ): Promise<{ elections: PageElection[]; notified: PageNotifiedElection[] }> {
    const [elections, held] = await Promise.all([this.listed(vta, hostDid, who), this.notified(vta, hostDid, who)]);
    const listedIds = new Set(elections.map((e) => e.electionId));
    const notified: PageNotifiedElection[] = held
      .filter((n) => !listedIds.has(n.electionId))
      .map((n) => ({
        electionId: n.electionId,
        audience: n.audience,
        status: n.status,
        ...(n.votingOpensAt !== undefined ? { votingOpensAt: n.votingOpensAt } : {}),
        ...(n.votingClosesAt !== undefined ? { votingClosesAt: n.votingClosesAt } : {}),
      }));
    return { elections, notified };
  }

  /** The party a notification the member's agent holds names for this
   *  election, while it stands: what `memberOf` is when the page named none.
   *  A withdrawn one names nothing (VTI-NTF-024). */
  private async notifiedAudience(vta: ActiveVta, hostDid: string, who: Identity, electionId: string): Promise<string | undefined> {
    const held = await this.notified(vta, hostDid, who);
    return held.find((n) => n.electionId === electionId && n.status === "available")?.audience;
  }

  /**
   * Read one election (step 5). Without presenting first, unless the member
   * already chose to present their membership for it; then, only where the
   * community answered `electionUnknown` and `memberOf` names the party, ask the
   * member whether to present their credential issued by exactly that party.
   */
  private async show(
    origin: string,
    vta: ActiveVta,
    hostDid: string,
    who: Identity,
    electionId: string,
    memberOf?: string,
  ): Promise<Read> {
    const key = ticketKey(hostDid, who.did, electionId);
    const chosen = await this.deps.disclosedFor(key);
    const readAs = (m: string): ElectionReadAs => ({ memberOf: m });
    if (chosen !== undefined && (memberOf === undefined || memberOf === chosen)) {
      const shown = (await this.offscreen(vta, { op: "show", hostDid, member: who.did, electionId, readAs: readAs(chosen) })) as ElectionShown;
      return { shown, readAs: readAs(chosen) };
    }
    try {
      return { shown: (await this.offscreen(vta, { op: "show", hostDid, member: who.did, electionId })) as ElectionShown };
    } catch (e) {
      if (!(e instanceof ElectionsPageRefusal) || e.code !== "electionUnknown") throw e;
      // The page named no party: the one a notification the member's agent
      // holds for this election names, if any (VTI-NTF-063).
      memberOf ??= await this.notifiedAudience(vta, hostDid, who, electionId);
      if (memberOf === undefined) throw e;
    }
    // The page chose `memberOf`. Answering "you hold none" at once, where a
    // holder gets a window, would tell any portal whether this member belongs
    // to any party it cares to name. So the window opens either way, and both
    // end in the same refusal unless the member shows a membership they hold.
    const held = (await this.offscreen(vta, { op: "membership", hostDid, member: who.did, memberOf })) as { held: boolean };
    const decided = await this.deps.prompt({
      kind: "disclose",
      origin,
      communityName: who.communityName,
      member: who.did,
      electionId,
      memberOf,
      ...(held.held ? {} : { notHeld: true as const }),
    });
    if (!held.held || !decided.approved) {
      throw new ElectionsPageRefusal("You chose not to show your membership, so the election was not read.", "declined");
    }
    const shown = (await this.offscreen(vta, { op: "show", hostDid, member: who.did, electionId, readAs: readAs(memberOf) })) as ElectionShown;
    // The community has now learnt the membership: later reads of this
    // election present it without asking again.
    await this.deps.rememberDisclosure(key, memberOf);
    return { shown, readAs: readAs(memberOf) };
  }

  private async takeTicket(
    origin: string,
    vta: ActiveVta,
    hostDid: string,
    who: Identity,
    electionId: string,
    fromVote: boolean,
    memberOf?: string,
  ): Promise<PageTicketView> {
    const { shown, readAs } = await this.show(origin, vta, hostDid, who, electionId, memberOf);
    // Under a credential roll the claim presents the member's credential for
    // `roll.memberOf` (VTI-VOT-025): one they hold, and only once they chose to.
    const presents = rollCredentialOf(shown) ?? undefined;
    if (presents) {
      const held = (await this.offscreen(vta, { op: "membership", hostDid, member: who.did, memberOf: presents.memberOf })) as {
        held: boolean;
      };
      if (!held.held) {
        // A window either way, and the answer a Cancel gets (see `show`).
        await this.deps.prompt({
          kind: "disclose",
          origin,
          communityName: who.communityName,
          member: who.did,
          electionId,
          memberOf: presents.memberOf,
          notHeld: true,
        });
        throw new ElectionsPageRefusal("You did not take a ticket.", "declined");
      }
    }
    const decided = await this.deps.prompt({
      kind: "ticket",
      origin,
      communityName: who.communityName,
      member: who.did,
      election: pageElectionViewOf(shown),
      fromVote,
      ...(presents ? { presents } : {}),
    });
    if (!decided.approved) throw new ElectionsPageRefusal("You did not take a ticket.", "declined");
    const got = (await this.offscreen(vta, {
      op: "takeTicket",
      hostDid,
      member: who.did,
      electionId,
      ...(readAs ? { readAs } : {}),
      ...(presents ? { presentFor: presents.memberOf } : {}),
      agreed: { manifestDigest: shown.manifestDigest },
    })) as {
      taken: boolean;
    };
    if (got.taken) await this.deps.rememberTicket(ticketKey(hostDid, who.did, electionId), this.deps.now());
    return { ticketHeld: true, taken: got.taken };
  }

  /**
   * Several tickets, decided once (VTI-BRD-034). Each election is read as
   * `takeTicket` reads it, but nothing is ever presented just to read one: an
   * election shown only to a party's members is `unavailable` here, and the
   * page takes it alone. The member sees every election in one window, each with
   * what claiming it presents; once they agree, each ticket is still its own
   * request to the community, a random pause after the last, and a failure of
   * one does not stop the rest.
   */
  private async takeTickets(
    origin: string,
    vta: ActiveVta,
    hostDid: string,
    who: Identity,
    electionIds: string[],
  ): Promise<PageTicketsView> {
    const held = new Set((await this.listed(vta, hostDid, who)).filter((e) => e.ticketHeld).map((e) => e.electionId));
    const outcome = new Map<string, PageBatchTicket>();
    const pending: { electionId: string; shown: ElectionShown; readAs?: ElectionReadAs; presents?: RollCredential }[] = [];
    const notEligible: { election: PageElectionView; presents: RollCredential }[] = [];
    for (const electionId of electionIds) {
      if (held.has(electionId)) {
        outcome.set(electionId, { electionId, outcome: "held" });
        continue;
      }
      let read: Read;
      try {
        read = await this.readQuietly(vta, hostDid, who, electionId);
      } catch (e) {
        outcome.set(
          electionId,
          e instanceof ElectionsPageRefusal && e.code === "electionUnknown"
            ? { electionId, outcome: "unavailable" }
            : { electionId, outcome: "failed", error: e instanceof Error ? e.message : String(e), code: pageErrorCode(e) },
        );
        continue;
      }
      const presents = rollCredentialOf(read.shown) ?? undefined;
      if (presents) {
        const has = (await this.offscreen(vta, { op: "membership", hostDid, member: who.did, memberOf: presents.memberOf })) as {
          held: boolean;
        };
        if (!has.held) {
          // Told to the page only once the member has seen the window: see `show`.
          outcome.set(electionId, { electionId, outcome: "notEligible" });
          notEligible.push({ election: pageElectionViewOf(read.shown), presents });
          continue;
        }
      }
      pending.push({ electionId, shown: read.shown, ...(read.readAs ? { readAs: read.readAs } : {}), ...(presents ? { presents } : {}) });
    }
    if (pending.length > 0 || notEligible.length > 0) {
      const decided = await this.deps.prompt({
        kind: "tickets",
        origin,
        communityName: who.communityName,
        member: who.did,
        elections: pending.map((p) => ({ election: pageElectionViewOf(p.shown), ...(p.presents ? { presents: p.presents } : {}) })),
        ...(notEligible.length > 0 ? { notEligible } : {}),
      });
      if (!decided.approved) throw new ElectionsPageRefusal("You did not take your tickets.", "declined");
      const sleep = this.deps.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
      const spacing = this.deps.ticketSpacingMs ?? defaultTicketSpacingMs;
      for (const [i, p] of pending.entries()) {
        if (i > 0) await sleep(spacing());
        try {
          const got = (await this.offscreen(vta, {
            op: "takeTicket",
            hostDid,
            member: who.did,
            electionId: p.electionId,
            ...(p.readAs ? { readAs: p.readAs } : {}),
            ...(p.presents ? { presentFor: p.presents.memberOf } : {}),
            agreed: { manifestDigest: p.shown.manifestDigest },
          })) as { taken: boolean };
          if (got.taken) await this.deps.rememberTicket(ticketKey(hostDid, who.did, p.electionId), this.deps.now());
          outcome.set(p.electionId, { electionId: p.electionId, outcome: got.taken ? "taken" : "held" });
        } catch (e) {
          outcome.set(p.electionId, {
            electionId: p.electionId,
            outcome: "failed",
            error: e instanceof Error ? e.message : String(e),
            code: pageErrorCode(e),
          });
        }
      }
    }
    return { tickets: electionIds.map((id) => outcome.get(id)!) };
  }

  /** Read an election without ever asking to present a membership: as the
   *  member chose to read it before, or plainly. */
  private async readQuietly(vta: ActiveVta, hostDid: string, who: Identity, electionId: string): Promise<Read> {
    const chosen = await this.deps.disclosedFor(ticketKey(hostDid, who.did, electionId));
    if (chosen !== undefined) {
      const readAs: ElectionReadAs = { memberOf: chosen };
      return { shown: (await this.offscreen(vta, { op: "show", hostDid, member: who.did, electionId, readAs })) as ElectionShown, readAs };
    }
    return { shown: (await this.offscreen(vta, { op: "show", hostDid, member: who.did, electionId })) as ElectionShown };
  }

  private async vote(
    origin: string,
    vta: ActiveVta,
    hostDid: string,
    who: Identity,
    electionId: string,
    memberOf?: string,
  ): Promise<PageVoteView> {
    const key = ticketKey(hostDid, who.did, electionId);
    // Whether the community issued the ticket, from the member's own list.
    const mine = (await this.listed(vta, hostDid, who)).find((e) => e.electionId === electionId);
    if (mine && !mine.ticketHeld) {
      // Take it and stop: a cast sent straight after its ticket can be paired
      // with it by time (CONVENTIONS §6 item 3).
      await this.takeTicket(origin, vta, hostDid, who, electionId, true, memberOf);
      return { ticketTaken: true };
    }
    if (!mine) {
      // An election put to a member party's members is never in the
      // community's list (VTI-VOT-015). Only one this wallet was told of by the
      // page, or already read presenting the membership, is gone on with; its
      // ticket is the one this wallet remembers taking, else it takes one. A
      // notification the member's agent holds names the party as a link does.
      if (memberOf === undefined && (await this.deps.disclosedFor(key)) === undefined) {
        memberOf = await this.notifiedAudience(vta, hostDid, who, electionId);
      }
      if (memberOf === undefined && (await this.deps.disclosedFor(key)) === undefined) {
        // The community's own answer, by its list: the code it would give.
        throw new ElectionsPageRefusal("No such election is open to you at this community.", "electionUnknown");
      }
      if ((await this.deps.ticketTakenAt(key)) === undefined) {
        const took = await this.takeTicket(origin, vta, hostDid, who, electionId, true, memberOf);
        // `taken: false`: the member's agent held it already, so go on to vote.
        if (took.taken) return { ticketTaken: true };
      }
    }

    const { shown, readAs } = await this.show(origin, vta, hostDid, who, electionId, memberOf);
    const { endpoint } = (await this.offscreen(vta, { op: "ballotBox", ballotBox: shown.manifest.ballotBox })) as {
      endpoint: string;
    };
    const takenAt = await this.deps.ticketTakenAt(key);
    const recent = takenAt !== undefined && this.deps.now() - takenAt < TICKET_TO_VOTE_GAP_MS;
    const voted = await this.deps.votedAt(key);
    const sending = this.sending.has(key);
    const election = pageElectionViewOf(shown);
    // No host permission for the ballot box is not a refusal: the window asks
    // for it, from the member's own click (`host-permissions.ts`).
    const decided = await this.deps.prompt({
      kind: "ballot",
      origin,
      communityName: who.communityName,
      member: who.did,
      election,
      manifest: shown.manifest,
      manifestDigest: shown.manifestDigest,
      boxOrigin: new URL(endpoint).origin,
      needsReach: !(await this.deps.canReach(endpoint)),
      ...(recent ? { ticketTakenAt: takenAt } : {}),
      ...(voted ? { voted } : {}),
      ...(sending ? { sending: true as const } : {}),
      // One that may never have arrived can be sent again under either rule.
      canRevote: !sending && shown.state === "voting" && (election.disclosure.revote === "replace" || voted?.status === "sent"),
    });
    // Whatever the member did in the window, the page hears the same.
    if (!decided.approved || decided.ballot === undefined) return { ticketTaken: false };

    // Not awaited by the page: the cast waits a random pause before it goes,
    // and the window shows each step. The page has its answer and the window may
    // be closed, so nothing else keeps the background for the receipt.
    const work = this.deps
      .awake(this.cast(vta, hostDid, who, electionId, shown, readAs, endpoint, decided.ballot as ElectionBallot, decided.window))
      .catch(() => undefined)
      .finally(() => this.casting.delete(work));
    this.casting.add(work);
    return { ticketTaken: false };
  }

  /**
   * Check the member's vote after close (VTI-VOT-053), and show the answer in
   * the wallet's own window. The page is answered the same whatever happened —
   * even a failure is shown only in the window — so it never learns whether the
   * member voted. An election read presenting a membership is read so again only
   * where the member chose that already (`disclosedFor`); nothing new is
   * presented for a check.
   */
  private async checkVote(vta: ActiveVta, hostDid: string, who: Identity, electionId: string): Promise<PageCheckVoteView> {
    const key = ticketKey(hostDid, who.did, electionId);
    const disclosed = await this.deps.disclosedFor(key);
    const remembered = (await this.deps.votedAt(key))?.manifestDigest;
    let outcome: VoteCheckOutcome;
    let title = `election ${electionId}`;
    try {
      const kept = (await this.offscreen(vta, { op: "receiptsKept", hostDid, member: who.did, electionId })) as {
        count: number;
        ballotBox?: string;
        manifestDigest?: string;
      };
      const votedIn = remembered ?? kept.manifestDigest;
      // The election is read, and the pause waited, whether or not there is a receipt to check.
      const check = (endpoint?: string) =>
        this.offscreen(vta, {
          op: "receiptsCheck",
          hostDid,
          member: who.did,
          electionId,
          ...(endpoint !== undefined ? { endpoint } : {}),
          delayMs: (this.deps.castDelayMs ?? castDelayMs)(),
          ...(votedIn !== undefined ? { votedIn } : {}),
          ...(disclosed !== undefined ? { readAs: { memberOf: disclosed } } : {}),
        });
      if (kept.count === 0 || !kept.ballotBox) {
        await check().catch(() => undefined);
        outcome = { ok: true, none: true };
      } else {
        const { endpoint } = (await this.offscreen(vta, { op: "ballotBox", ballotBox: kept.ballotBox }).catch(async (e: unknown) => {
          await check().catch(() => undefined);
          throw e;
        })) as { endpoint: string };
        if (!(await this.deps.canReach(endpoint))) {
          await check().catch(() => undefined);
          throw new ElectionsPageRefusal(
            `The wallet may not reach the ballot box at ${new URL(endpoint).host}, so it cannot ask where your vote is on its board. Allow it from the wallet's popup, then check again.`,
            "hostPermissionRequired",
          );
        }
        const checked = (await check(endpoint)) as {
          deleted: boolean;
          treeSize: number;
          takenAt: number;
          closedEarly: boolean;
          receipts: { leafIndex: number; status: string }[];
          untold?: true;
          unchecked?: UncheckedReceipt[];
          title?: string;
        };
        if (checked.title) title = checked.title;
        outcome = {
          ok: true,
          deleted: checked.deleted,
          treeSize: checked.treeSize,
          takenAt: checked.takenAt,
          ...(checked.closedEarly ? { closedEarly: true as const } : {}),
          ...(checked.untold ? { untold: true as const } : {}),
          receipts: checked.receipts,
          ...(checked.unchecked ? { unchecked: checked.unchecked } : {}),
          ...(votedIn === undefined ? { notHeld: true as const } : {}),
        };
      }
    } catch (e) {
      outcome = { ok: false, error: e instanceof Error ? e.message : String(e) };
    }
    await this.deps.prompt({ kind: "check", communityName: who.communityName, electionTitle: title, outcome });
    return {};
  }

  /**
   * Open an election the member holds a notification of, from the wallet's own
   * notifications view (VTI-NTF-063). Not a page's call: the console's, which
   * names only the held record. The community, the election, the member (the
   * DID the notification was addressed to) and the party come from the record
   * as the VTA holds it.
   *
   * The election is read without presenting first. Only when the community
   * answers `electionUnknown` is the member asked whether to present their
   * membership credential issued by exactly the notification's audience
   * (VTI-VOT-016) — and that answer comes back from the console as `present`.
   * Once presented, the choice is remembered for the election as a page's is.
   */
  async openNotified(params: { contextId: string; recordId: string; present?: boolean }): Promise<RuntimeNotifiedElectionResponse> {
    try {
      const active = await this.deps.active();
      if (!active.ok) throw new ElectionsPageRefusal(active.error, active.code ?? "notConnected");
      const vta = active.vta;
      const ref = { contextId: params.contextId, recordId: params.recordId };
      const target = (await this.offscreen(vta, { op: "notifiedTarget", ...ref })) as NotifiedElection & { endpoint: string };
      const base = { community: target.community };
      if (!(await this.deps.canReach(target.endpoint))) {
        return { ok: true, result: { kind: "needsReach", origin: new URL(target.endpoint).origin, ...base } };
      }
      const key = ticketKey(target.community, target.addressee, target.electionId);
      const who = { ...base, member: target.addressee, audience: target.audience };
      const shownAs = (shown: ElectionShown, presented: boolean): NotifiedElectionOutcome => ({
        kind: "shown",
        election: pageElectionViewOf(shown),
        presented,
        ...who,
      });
      if (params.present === true || (await this.deps.disclosedFor(key)) === target.audience) {
        const shown = (await this.offscreen(vta, { op: "notifiedShow", ...ref, present: true })) as ElectionShown;
        // The community has now learnt the membership: later reads of this
        // election, here or from its portal, present it without asking again.
        await this.deps.rememberDisclosure(key, target.audience);
        return { ok: true, result: shownAs(shown, true) };
      }
      try {
        return { ok: true, result: shownAs((await this.offscreen(vta, { op: "notifiedShow", ...ref })) as ElectionShown, false) };
      } catch (e) {
        if (!(e instanceof ElectionsPageRefusal) || e.code !== "electionUnknown") throw e;
      }
      const { held } = (await this.offscreen(vta, { op: "notifiedMembership", ...ref })) as { held: boolean };
      return { ok: true, result: { kind: "needsPresent", audience: target.audience, held, ...base, member: target.addressee } };
    } catch (e) {
      return pageFailure(e);
    }
  }

  /** The cast, step by step, reported to the ballot window `window`. A window
   *  closed early does not stop it; a failure it can no longer show opens one. */
  private async cast(
    vta: ActiveVta,
    hostDid: string,
    who: Identity,
    electionId: string,
    shown: ElectionShown,
    readAs: ElectionReadAs | undefined,
    endpoint: string,
    ballot: ElectionBallot,
    window: string | undefined,
  ): Promise<void> {
    let open = window !== undefined;
    const report = async (state: CastProgress): Promise<void> => {
      if (!open || window === undefined) return;
      open = await this.deps.progress(window, state).catch(() => false);
    };
    const host = new URL(endpoint).host;
    const key = ticketKey(hostDid, who.did, electionId);
    // One cast at a time for an election, whatever window or tab it came from:
    // the slower of two would replace the other, or take back its note.
    const underWay = this.sending.has(key);
    let mine = !underWay;
    if (mine) this.sending.add(key);
    const release = () => {
      if (mine) this.sending.delete(key);
      mine = false;
    };
    let before: RememberedVote | undefined;
    /** The last vote whose outcome is known. */
    let earlier: RememberedVote | undefined;
    let noted = false;
    let step: CastStep = "check";
    try {
      await report({ phase: "running", step });
      if (underWay) {
        throw new ElectionsPageRefusal(
          "Your wallet is still sending another vote of yours in this election, so this one was not sent. Look again in a minute, from the community’s portal.",
          "voteUnderWay",
        );
      }
      const refused = ballotRefusal(shown.manifest, shown.manifestDigest, ballot);
      if (refused) throw new ElectionsPageRefusal(refused, "invalidCall");
      // Said in the window alone: the page would learn that the member voted.
      before = await this.deps.votedAt(key);
      earlier = before?.status === "sent" ? before.earlier : before;
      const votedIn = before?.manifestDigest;
      if (votedIn !== undefined && votedIn !== shown.manifestDigest) {
        throw new ElectionsPageRefusal(
          `The community changed this election after you ${before?.status === "sent" ? "last tried to vote" : "voted"} in it. ` +
            "This vote was not sent. Ask the community whether votes sent before the change still count, and how to vote now.",
          "manifestMismatch",
        );
      }
      if (!(await this.deps.canReach(endpoint))) {
        throw new ElectionsPageRefusal(
          `The wallet may not reach the ballot box at ${host}, so nothing was sent. Vote again and allow it when asked.`,
          "hostPermissionRequired",
        );
      }

      // Before anything is sent, so that the next window tells of this vote
      // whatever stops the wallet from here on. Without it nothing is sent.
      const note: RememberedVote = {
        on: dayOf(this.deps.now()),
        status: "sent",
        manifestDigest: shown.manifestDigest,
        closesAt: Date.parse(shown.manifest.votingClosesAt),
        ...(earlier ? { earlier } : {}),
      };
      await this.deps.rememberVote(key, note).catch(() => {
        throw new ElectionsPageRefusal("The wallet could not note that you are voting, so nothing was sent. Try again.", "unclassified");
      });
      noted = true;

      step = "seal";
      await report({ phase: "running", step });
      const prepared = (await this.offscreen(vta, {
        op: "castPrepare",
        hostDid,
        member: who.did,
        electionId,
        ballot,
        ...(readAs ? { readAs } : {}),
      })) as {
        castDocument: Record<string, unknown>;
        ballotBox: string;
      };

      step = "wait";
      const delayMs = (this.deps.castDelayMs ?? castDelayMs)();
      await report({ phase: "running", step, waitMs: delayMs, waitUntil: this.deps.now() + delayMs });
      const { receipt } = (await this.offscreen(vta, {
        op: "castPost",
        castDocument: prepared.castDocument,
        ballotBox: prepared.ballotBox,
        endpoint,
        delayMs,
      }).catch((e: unknown) => {
        step = "send";
        throw e;
      })) as { receipt: Record<string, unknown> };

      // The ballot box counted it: what follows cannot undo that.
      step = "receipt";
      await report({ phase: "running", step });
      const said = (receipt.payload ?? {}) as { outcome?: unknown; leafIndex?: unknown };
      let status = typeof said.outcome === "string" ? said.outcome : "counted";
      let leafIndex = typeof said.leafIndex === "number" ? said.leafIndex : undefined;
      let receiptNotChecked: string | undefined;
      let receiptRefused: RefusedReceipt | undefined;
      try {
        const kept = (await this.offscreen(vta, { op: "castKeep", hostDid, member: who.did, electionId, receipt })) as {
          status?: string;
          leafIndex?: number;
          refused?: string;
        };
        if (kept.refused !== undefined) {
          receiptRefused = { said: kept.refused, receipt };
          status = "unreliable";
        }
        if (typeof said.outcome !== "string" && typeof kept.status === "string") status = kept.status;
        if (typeof kept.leafIndex === "number") leafIndex = kept.leafIndex;
      } catch (e) {
        receiptNotChecked = e instanceof Error ? e.message : String(e);
      }
      const at = this.deps.now();
      // The board entry is told in this window; the wallet keeps the day, the outcome and the election.
      await this.deps.rememberVote(key, { on: dayOf(at), status: outcomeToKeep(status), manifestDigest: shown.manifestDigest }).catch(() => undefined);
      release();
      await report({ phase: "done", at, status, ...(leafIndex !== undefined ? { leafIndex } : {}), ...(receiptNotChecked !== undefined ? { receiptNotChecked } : {}), ...(receiptRefused !== undefined ? { receiptRefused } : {}) });
      if (receiptRefused !== undefined && !open) {
        await this.deps.prompt({
          kind: "cast",
          communityName: who.communityName,
          electionTitle: electionName(shown.manifest),
          outcome: { ok: false, error: receiptRefused.said, receiptRefused },
        });
      }
    } catch (e) {
      const error = e instanceof Error ? e.message : String(e);
      const code = pageErrorCode(e);
      const taken = step !== "check" && step !== "seal" && !NOT_TAKEN.has(code);
      // What was noted is taken back where this vote is not in. Where the ballot
      // box names an earlier one, that is remembered: as it was, if its outcome is known.
      if (noted && code === "alreadyVoted") {
        await this.replaceNote(key, earlier ?? { ...(before ?? { on: dayOf(this.deps.now()) }), status: "votedBefore" }).catch(() => undefined);
      } else if (noted && !taken) {
        await this.replaceNote(key, before).catch(() => undefined);
      }
      release();
      const next = {
        ...(taken && code !== "alreadyVoted" ? { unsure: true as const } : {}),
        ...(!taken && !NO_USE_AGAIN.has(code) ? { again: true as const } : {}),
      };
      await report({ phase: "failed", step, error, ...next });
      if (!open) {
        await this.deps.prompt({
          kind: "cast",
          communityName: who.communityName,
          electionTitle: electionName(shown.manifest),
          outcome: { ok: false, error, ...next },
        });
      }
    }
  }

  /** Put `vote` in the place of a vote noted as sent, and of no other. */
  private async replaceNote(key: string, vote: RememberedVote | undefined): Promise<void> {
    if ((await this.deps.votedAt(key))?.status !== "sent") return;
    await (vote ? this.deps.rememberVote(key, vote) : this.deps.forgetVote(key));
  }
}
