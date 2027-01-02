/// <reference types="chrome" />

// The work behind a page's `window.vtaWallet.elections.*` — the offscreen
// document's half.
//
// The background has already checked that the page is the community's portal
// and which of the member's identities it is for (`elections-page.ts`), and
// for a ticket or a vote the person decided in the wallet's window. This module
// asks the member's VTA and carries what it returns:
//
// - a read or the ticket request goes to the community exactly as the VTA
//   signed it as the member (`vta/pcs/voter/{read,register}`), and the reply is
//   believed only once it is the community's;
// - a cast goes to the ballot box exactly as the VTA built it under a key made
//   for that cast alone, after a random pause, and the receipt goes back to the
//   VTA (`voter/receipt`). Nothing here sends a ballot or a cast to the
//   community. The reference is `pnm elections`. It runs as three operations
//   (`castPrepare`, `castPost`, `castKeep`) so the background can show the
//   member each step as it happens; the pause is the background's to choose
//   (`castDelayMs`), and is capped here. The ballot box is asked after that pause,
//   in a cast and in a check.
// - after close, a vote is checked (VTI-VOT-053): the VTA lists the receipts it
//   keeps (`voter/receipts/list`), the community's head at close comes from
//   `show` — or from the tombstone once the election's board is deleted
//   (VTI-BRD-009) — each cast's inclusion proof comes from the ballot box over
//   this document's own connection, never through the VTA or the community,
//   and the VTA checks each (`voter/receipt`). Nothing of it reaches the page.
// - under a credential roll (VTI-VOT-025), the VTA presents the member's
//   membership credential issued by exactly the roll's `memberOf` — in the
//   ticket claim, and in a read of an election put to a member party's members
//   (VTI-VOT-015) — and only where the background says the member chose to
//   (`presentFor`, `readAs`; VTI-VOT-016). The credential is picked here from
//   the member's vault, by its issuer; its handle never leaves this document.
// - every election read is held to what was asked and to its own digest
//   (`requireElectionShown`), here and in one place, so the background, its
//   windows and a cast only ever see a manifest its digest names.

import { credVaultQuery } from "@openvtc/pnm-core";
import {
  ELECTION_KIND,
  notificationsListAll,
  notificationsShow,
  notifiedElectionOf,
  type NotifiedElection,
} from "@openvtc/pnm-core/notifications";
import { resolveDidDocument } from "@openvtc/pnm-core/didcomm";
import { trustTaskBaseFromDocument, trustTaskUrl, type TrustTaskSender } from "@openvtc/pnm-core/vta";
import {
  ElectionInvalidError,
  OobRefusedError,
  ballotRefusal,
  closingCheckpoint,
  fetchInclusion,
  hasDidCharacters,
  MAX_CAST_DELAY_MS,
  membershipCredentialFor,
  pcsCast,
  pcsVoterAccept,
  pcsVoterRead,
  pcsVoterReceipt,
  pcsVoterReceiptsList,
  receiptLeaf,
  receiptsExtOf,
  pcsVoterRegister,
  postCast,
  postCommunityTask,
  requireElectionShown,
  rollCredentialOf,
  shownCode,
  type ElectionBallot,
  type ElectionShown,
  type KeptHeads,
  type OobDocument,
  type ReadPresenting,
  type VoterTarget,
} from "@openvtc/pnm-core/vtc";

import type { ElectionReadAs, OffscreenElectionsPageOp, UncheckedReceipt } from "./bridge-protocol.js";
import {
  identitiesAt,
  resolveCommunity,
  type DirectoryIdentity,
  type VerifiedCommunity,
} from "./directory-page-offscreen.js";

export interface ElectionsPageDeps {
  /** The member's VTA session, and the wallet's identity and the VTA as its
   *  Trust Tasks address them. */
  agent(vtaDid: string, restBaseUrl?: string): Promise<{ sender: TrustTaskSender; holder: { did: string }; service: { did: string } }>;
  /** The member's `didSelfIssued` vault entries. */
  identities(vtaDid: string, restBaseUrl?: string): Promise<DirectoryIdentity[]>;
  /** The VTA context the member's identity `did` lives in: where their voter keys are derived. */
  contextOf(vtaDid: string, restBaseUrl: string | undefined, did: string): Promise<string | null>;
  /** The community, resolved and verified afresh. Defaults to its DID document. */
  community?(hostDid: string): Promise<VerifiedCommunity>;
  /** A DID document, for the ballot box. Defaults to resolving it. */
  resolve?(did: string): Promise<Record<string, unknown>>;
  fetch?: typeof fetch;
  /** The pause before a cast goes, and before a document the community answered
   *  `indeterminate` is resent; defaults to a real one. */
  sleep?(ms: number): Promise<void>;
  now?(): number;
}

/** A refusal in the person's words, with the refusing party's code (its local
 *  name) for the background to switch on — or a wallet code
 *  (`page-error.ts`) for what this document decided. Carried to the page. */
export class ElectionsWorkError extends Error {
  constructor(
    message: string,
    readonly code?: string,
  ) {
    super(message);
    this.name = "ElectionsWorkError";
  }
}

/** The local name of a VTA refusal's Trust Task error code (`details.code`). */
function vtaRefusalCode(e: unknown): string | undefined {
  const code = (e as { details?: { code?: unknown } } | null)?.details?.code;
  return typeof code === "string" ? code.slice(code.lastIndexOf(":") + 1) : undefined;
}

/** What the VTA says of a receipt it answers `receiptInvalid` for: that it
 *  keeps it, not checked yet, and whether the board holds its entry. */
function receiptSaid(e: unknown): { stored: boolean; onBoard?: boolean } {
  const details = (e as { details?: { details?: Record<string, unknown> } } | null)?.details?.details;
  const said = (details?.["org.openvtc.elections"] ?? {}) as { stored?: unknown; onBoard?: unknown };
  const stored = vtaRefusalCode(e) === "receiptInvalid" && said.stored === true;
  return { stored, ...(stored && typeof said.onBoard === "boolean" ? { onBoard: said.onBoard } : {}) };
}

/** What the community or the VTA said, in the person's words. */
function refusalWords(e: unknown, community: string): Error {
  if (e instanceof ElectionsWorkError) return e;
  const text = e instanceof Error ? e.message : String(e);
  if (e instanceof OobRefusedError) {
    const local = e.code.slice(e.code.lastIndexOf(":") + 1);
    const said: Record<string, string> = {
      electionUnknown: `${community} shows you no such election — it may not be open to you, or no longer keeps it.`,
      indeterminate: `${community} could not check your membership credential just now: its issuer's DID document or status list could not be read. Nothing was recorded. Try again in a little while.`,
      presentationRequired: `${community} needs your membership credential to give you a ticket for this election.`,
      membershipNotProven: `${community} did not accept your membership credential for this election.`,
      membershipRevoked: `Your membership credential for this election has been revoked.`,
      rollUntrusted: `${community} no longer accepts the party this election's roll names. Ask the community about it.`,
      notOpen: "Tickets for this election are not being issued now.",
      alreadyIssued: `${community} has issued your ticket for this election already.`,
      notEligible: "This election's roll does not admit you.",
      manifestMismatch: `${community} changed this election while you were taking your ticket. Try again.`,
      permissionDenied: `${community} doesn't count you as an active member.`,
    };
    return new ElectionsWorkError(said[local] ?? `${community} refused (${shownCode(e.code)}).`, local);
  }
  const vta = vtaRefusalCode(e);
  const vtaSaid: Record<string, string> = {
    membershipCredentialMismatch: "Your agent will present only a membership credential issued by the party this election names, and that one was not.",
    membershipCredentialUnusable: "Your agent cannot present that membership credential: it is not in your vault, not about you, revoked or out of date.",
    membershipCredentialRequired: "This election's roll asks for your membership credential, and none was given to your agent.",
  };
  if (vta && vtaSaid[vta]) return new ElectionsWorkError(vtaSaid[vta]!, vta);
  if (/memberNotHeld/.test(text)) {
    return new ElectionsWorkError("Your agent holds no key of the identity you signed in with that you may act as.", "memberNotHeld");
  }
  return e instanceof Error ? e : new Error(text);
}

/** The ballot box's cast door, `<TrustTaskHTTPS base>/trust-tasks`, from its DID document. */
export async function ballotBoxEndpoint(
  ballotBox: string,
  resolve: (did: string) => Promise<Record<string, unknown>> = resolveDidDocument,
): Promise<string> {
  const base = trustTaskBaseFromDocument(await resolve(ballotBox));
  if (!base) throw new Error(`The ballot box ${ballotBox} advertises no HTTPS door to cast on.`);
  return trustTaskUrl(base);
}

/** Wait `ms`, at most the longest pause before a cast. */
async function pause(deps: ElectionsPageDeps, ms: number): Promise<void> {
  const delay = Math.min(Math.max(0, Math.floor(Number(ms) || 0)), MAX_CAST_DELAY_MS);
  await (deps.sleep ?? ((d) => new Promise<void>((r) => setTimeout(r, d))))(delay);
}

/** The member's voter reads and credentials at one community, as `target`. */
async function voterWork(
  deps: ElectionsPageDeps,
  vta: { vtaDid: string; restBaseUrl?: string },
  target: VoterTarget,
  now: () => number,
  community: (hostDid: string) => Promise<VerifiedCommunity>,
) {
  const verified = await community(target.community);
  const sendOpts = {
    vtcDid: target.community,
    vtcDocument: verified.document,
    trustTaskEndpoint: verified.endpoint,
    ...(deps.fetch ? { fetch: deps.fetch } : {}),
    // The wait before a document the community could not yet check goes again.
    ...(deps.sleep ? { sleep: deps.sleep } : {}),
    ...(deps.now ? { now: deps.now } : {}),
  };
  const { sender, holder, service } = await deps.agent(vta.vtaDid, vta.restBaseUrl);
  const agent = { holder, service };

  /** The member's membership credential issued by exactly `memberOf`, about
   *  them: its vault handle, or `null` when they hold none. */
  const membership = async (memberOf: string): Promise<string | null> => {
    const held = await credVaultQuery(sender, { holder, service, issuerDid: memberOf, subjectDid: target.member, status: "valid" });
    return membershipCredentialFor(held, memberOf, now());
  };
  const noMembership = (memberOf: string) =>
    new ElectionsWorkError(`You don't hold a membership credential issued by ${memberOf}, so you are not a member of that party here.`, "membershipNotHeld");
  const presenting = async (readAs: ElectionReadAs | undefined): Promise<ReadPresenting | undefined> => {
    if (!readAs) return undefined;
    const handle = await membership(readAs.memberOf);
    if (!handle) throw noMembership(readAs.memberOf);
    return { membershipCredential: handle, memberOf: readAs.memberOf };
  };

  /** A document the VTA signed as the member, sent to the community unchanged. */
  const toCommunity = async <P>(doc: unknown, label: string): Promise<P> => {
    const reply = await postCommunityTask<P>(doc as OobDocument, sendOpts, label, "authentication");
    return reply.payload;
  };
  const read = async <P>(which: "list" | "show" | "tombstone", payload: Record<string, unknown>, readAs?: ElectionReadAs): Promise<P> => {
    // A presenting read is a fresh document each time: the community accepts a
    // presentation in one document once (show/0.6 item 8).
    const signed = await pcsVoterRead(sender, agent, target, which, payload, await presenting(readAs));
    return toCommunity<P>(signed.document, which === "tombstone" ? "vtc/elections/tombstones/show" : `vtc/elections/${which}`);
  };
  const show = async (electionId: string, readAs?: ElectionReadAs): Promise<ElectionShown> => {
    const shown = await read<ElectionShown>("show", { electionId }, readAs);
    await requireElectionShown(shown, { community: target.community, electionId });
    return shown;
  };
  return { sender, agent, membership, noMembership, toCommunity, read, show };
}

/** Run one elections operation. Throws with a message fit for the person. */
export async function runElectionsPageOp(
  deps: ElectionsPageDeps,
  vta: { vtaDid: string; restBaseUrl?: string },
  op: OffscreenElectionsPageOp,
): Promise<unknown> {
  const now = deps.now ?? Date.now;
  const community = (hostDid: string) => (deps.community ?? ((d) => resolveCommunity(d, now)))(hostDid);
  if (op.op === "portal") {
    const { portalOrigin, endpoint } = await community(op.hostDid);
    return { portalOrigin, endpoint };
  }
  if (op.op === "ballotBox") {
    return { endpoint: await ballotBoxEndpoint(op.ballotBox, deps.resolve) };
  }
  if (op.op === "castPost") {
    // So the cast's arrival is not timed to anything the community saw. The
    // ballot box's DID is looked up here too.
    await pause(deps, op.delayMs);
    const door = await ballotBoxEndpoint(op.ballotBox, deps.resolve).catch((e: unknown) => {
      throw new ElectionsWorkError(`Your vote was not sent: ${e instanceof Error ? e.message : String(e)}`, "voteNotSent");
    });
    if (door !== op.endpoint) {
      throw new ElectionsWorkError("The ballot box now names another door than the one you allowed. Your vote was not sent. Vote again.", "ballotBoxMoved");
    }
    const receipt = await postCast(op.castDocument, {
      ballotBox: op.ballotBox,
      endpoint: op.endpoint,
      ...(deps.fetch ? { fetch: deps.fetch } : {}),
    });
    return { receipt };
  }
  // An election the member was notified of (VTI-NTF-063), opened from the
  // wallet's own view: the community, the election and the member it was
  // addressed to come from the notification the VTA holds — read afresh here,
  // never taken from the caller — and the member need not sign in to that
  // community at all (a member of a party the community's roll names).
  if (op.op === "notifiedTarget" || op.op === "notifiedShow" || op.op === "notifiedMembership") {
    const { sender, holder, service } = await deps.agent(vta.vtaDid, vta.restBaseUrl);
    const held = notifiedElectionOf((await notificationsShow(sender, { holder, service }, op.contextId, op.recordId)).item);
    if (!held) throw new ElectionsWorkError("That notification is not of an election.", "notAnElection");
    // The wallet's own sentences name both parties: only a DID goes into one.
    if (![held.community, held.audience].every(hasDidCharacters)) throw new ElectionInvalidError("its notification names a party by something that is not a DID");
    if (op.op === "notifiedTarget") {
      const { endpoint } = await community(held.community);
      return { ...held, endpoint };
    }
    if (held.status === "withdrawn") {
      throw new ElectionsWorkError("The community withdrew this election: it is cancelled, or no longer open to you.", "withdrawn");
    }
    const target: VoterTarget = { contextId: held.contextId, community: held.community, member: held.addressee };
    const work = await voterWork(deps, vta, target, now, community);
    try {
      if (op.op === "notifiedMembership") return { held: (await work.membership(held.audience)) !== null };
      return await work.show(held.electionId, op.present ? { memberOf: held.audience } : undefined);
    } catch (e) {
      throw refusalWords(e, "The community");
    }
  }

  const entries = identitiesAt(await deps.identities(vta.vtaDid, vta.restBaseUrl), op.hostDid);
  if (op.op === "members") {
    return entries.map((e) => ({ did: e.principalDid as string, communityName: e.label?.trim() || "This community" }));
  }

  const entry = entries.find((e) => e.principalDid === op.member);
  if (!entry) throw new ElectionsWorkError("The wallet holds no such identity for this community.", "identityUnknown");
  // The name an identity is kept under may be the community's own choice: no
  // refusal has it in a sentence.
  const name = "The community";
  const contextId = await deps.contextOf(vta.vtaDid, vta.restBaseUrl, op.member);
  if (!contextId) {
    throw new ElectionsWorkError("Your agent does not list the identity you signed in with, so it cannot vote as it.", "identityUnknown");
  }
  const target: VoterTarget = { contextId, community: op.hostDid, member: op.member };

  if (op.op === "notified") {
    // The notifications of this community's elections the VTA holds in the
    // context of the identity the member uses there (VTI-NTF-050, VTI-NTF-063).
    // A read of the member's own agent: nothing is sent to the community or to
    // anyone else because of it (VTI-NTF-053).
    const { sender, holder, service } = await deps.agent(vta.vtaDid, vta.restBaseUrl);
    const held = await notificationsListAll(sender, { holder, service }, contextId, { kind: ELECTION_KIND, heldBy: op.hostDid });
    return held
      .map(notifiedElectionOf)
      .filter((n): n is NotifiedElection => n !== null && n.community === op.hostDid && hasDidCharacters(n.audience));
  }

  const { sender, agent, membership, noMembership, toCommunity, read, show } = await voterWork(deps, vta, target, now, community);

  try {
    switch (op.op) {
      case "list":
        return await read("list", {});
      case "show":
        return await show(op.electionId, op.readAs);
      case "membership":
        return { held: (await membership(op.memberOf)) !== null };
      case "takeTicket": {
        const shown = await show(op.electionId, op.readAs);
        // The ticket is for the election the member was shown, and no other.
        if (op.agreed?.manifestDigest !== shown.manifestDigest) {
          throw new ElectionsWorkError(
            `${name} changed this election while you were taking your ticket. No ticket was taken; open the election again.`,
            "manifestMismatch",
          );
        }
        // Under a credential roll the claim presents the member's credential for
        // `roll.memberOf` — only the one the member was told of and chose to
        // show (VTI-VOT-016, VTI-VOT-025).
        const roll = rollCredentialOf(shown);
        let credential: string | undefined;
        if (roll) {
          if (op.presentFor !== roll.memberOf) {
            throw new ElectionsWorkError(
              `${name} changed whose membership this election's ticket asks for. Nothing was presented; open the election again.`,
              "rollChanged",
            );
          }
          credential = (await membership(roll.memberOf)) ?? undefined;
          if (!credential) throw noMembership(roll.memberOf);
        }
        let registered;
        try {
          registered = await pcsVoterRegister(sender, agent, target, shown, credential);
        } catch (e) {
          // The agent holds this election's ticket already.
          if (/ticketHeld/.test(e instanceof Error ? e.message : String(e))) return { taken: false };
          throw e;
        }
        if (registered.manifestDigest !== shown.manifestDigest) {
          throw new Error(`Your agent computed another digest for this election than the community shows. No ticket was taken.`);
        }
        if (!registered.ticketDocument) throw new Error("Your agent did not sign the ticket request as you.");
        const issued = await toCommunity<Record<string, unknown>>(registered.ticketDocument, "vtc/elections/tickets/issue");
        const { ext: _ext, ...response } = issued;
        await pcsVoterAccept(sender, agent, target, op.electionId, shown.parameters, response);
        return { taken: true };
      }
      case "castPrepare": {
        const shown = await show(op.electionId, op.readAs);
        const ballot = op.ballot as ElectionBallot;
        const refused = ballotRefusal(shown.manifest, shown.manifestDigest, ballot);
        if (refused) throw new Error(`${refused} ${name} may have changed the election since you filled it in.`);
        // The ballot box's door is looked up in `castPost`.
        const { castDocument } = await pcsCast(sender, agent, target, shown, ballot);
        return { castDocument, ballotBox: shown.manifest.ballotBox };
      }
      case "castKeep": {
        const kept = await pcsVoterReceipt(sender, agent, target, op.electionId, op.receipt).catch((e: unknown) => {
          // Refused, and not only not checked yet: the vote cannot be shown to count.
          if (vtaRefusalCode(e) === "receiptInvalid" && !receiptSaid(e).stored) return { refused: refusalWords(e, name).message };
          throw e;
        });
        if ("refused" in kept) return kept;
        return { status: kept.status, ...(kept.leafIndex !== undefined ? { leafIndex: kept.leafIndex } : {}) };
      }
      case "receiptsKept": {
        const kept = await pcsVoterReceiptsList(sender, agent, target, op.electionId).catch((e: unknown) => {
          // No record of the election: the member took no ticket through this
          // agent, or it has swept the receipts since (30 days after close).
          if (vtaRefusalCode(e) === "notFound") return null;
          throw e;
        });
        if (!kept) return { count: 0 };
        const { manifestDigest, unchecked } = receiptsExtOf(kept);
        return {
          count: kept.receipts.length + unchecked.length,
          ballotBox: kept.ballotBox,
          ...(manifestDigest !== undefined ? { manifestDigest } : {}),
        };
      }
      case "receiptsCheck": {
        // The heads the community kept: `show`, and once the board the election
        // was opened on is deleted, its tombstone (VTI-BRD-009).
        const readHeads = async () => {
          let heads: KeptHeads;
          let deleted = false;
          try {
            heads = (await show(op.electionId, op.readAs)) as unknown as KeptHeads;
          } catch (e) {
            if (!(e instanceof OobRefusedError) || !e.code.endsWith("electionUnknown")) throw e;
            const tombstone = await read<KeptHeads & { electionId?: unknown; manifestDigest?: unknown }>("tombstone", { electionId: op.electionId });
            if (tombstone.electionId !== op.electionId) {
              throw new ElectionInvalidError("it is about another election than the one asked for");
            }
            heads = tombstone;
            deleted = true;
          }
          // Either answer states the election's digest: the one the member voted in.
          if (op.votedIn !== undefined && (heads as { manifestDigest?: unknown }).manifestDigest !== op.votedIn) {
            throw new ElectionsWorkError(
              "The community now shows another election than the one you voted in, so your vote was not checked. Your agent keeps its receipt until 30 days after voting closes: raise it with the community now.",
              "manifestMismatch",
            );
          }
          // What a tombstone's head is held to comes with the receipts.
          return { heads, deleted, ...(deleted ? {} : { closing: closingCheckpoint(heads, false, now()) }) };
        };
        // The pause follows whatever the read came to.
        const found = await readHeads().then(
          (value) => ({ value }),
          (error: unknown) => ({ error }),
        );
        await pause(deps, op.delayMs);
        const { endpoint } = op;
        if (endpoint === undefined) return {};
        if ("error" in found) throw found.error;
        const { heads, deleted } = found.value;
        const kept = await pcsVoterReceiptsList(sender, agent, target, op.electionId);
        const beside = receiptsExtOf(kept);
        const { document: checkpoint, treeSize, takenAt, closedEarly, untold } =
          found.value.closing ?? closingCheckpoint(heads, deleted, now(), beside);
        const listed = kept.receipts as Record<string, unknown>[];
        // Such a head may be from before a vote, which says nothing against the
        // ballot box. The community may still have to keep the last one.
        if (untold && [...listed, ...beside.unchecked].some((r) => (receiptLeaf(r) ?? -1) >= treeSize)) {
          const date = new Date(takenAt).toLocaleString();
          throw new ElectionsWorkError(
            deleted
              ? `The newest head in the community's record of this deleted election, of ${date}, is from before a vote of yours. This does not show that your vote was left out. Ask the community for the head from the close.`
              : `Voting was closed early, and the newest head of the board the community keeps, of ${date}, is from before a vote of yours. Try again in a little while. If that does not change, ask the community for the head from the close.`,
          );
        }
        const check = async (receipt: Record<string, unknown>) => {
          const inclusion = await fetchInclusion(receipt, target.community, treeSize, {
            ballotBox: kept.ballotBox,
            endpoint,
            ...(deps.fetch ? { fetch: deps.fetch } : {}),
          });
          const checked = await pcsVoterReceipt(sender, agent, target, op.electionId, receipt, { checkpoint, inclusion });
          return { leafIndex: checked.leafIndex, status: checked.status };
        };
        const receipts = [];
        for (const receipt of listed) receipts.push(await check(receipt));
        // Of one it has not checked, the VTA still says whether the board holds its entry.
        const unchecked: UncheckedReceipt[] = [];
        for (const receipt of beside.unchecked) {
          const leafIndex = receiptLeaf(receipt);
          try {
            if (leafIndex === null) throw new Error("no entry");
            receipts.push(await check(receipt));
          } catch (e) {
            const { onBoard } = receiptSaid(e);
            unchecked.push({ leafIndex, ...(onBoard !== undefined ? { onBoard } : {}), ...(beside.final ? { final: true as const } : {}) });
          }
        }
        const title = deleted ? undefined : (heads as { manifest?: { title?: unknown } }).manifest?.title;
        return {
          deleted,
          treeSize,
          takenAt,
          closedEarly,
          ...(untold ? { untold } : {}),
          receipts,
          ...(unchecked.length > 0 ? { unchecked } : {}),
          ...(typeof title === "string" && title.trim() ? { title } : {}),
        };
      }
    }
  } catch (e) {
    throw refusalWords(e, name);
  }
}
