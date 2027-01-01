// The wallet's own windows for a member's election (`elections-page.ts`): taking
// a ticket, and the ballot window — which asks to reach the ballot box if it
// must, says so if this wallet voted already, takes the ballot, and then stays
// open showing each step of the cast until the ballot box's receipt is kept.
// The portal never draws these. Its page is the community's own code and knows who is signed in,
// so the member's choices exist only here and in their VTA: the community is
// never trusted to learn how anyone voted (VTI-VOT-001).
//
// Every word of the election — titles, questions, options — is the community's
// text, rendered as text. The ballot is checked here by the ballot box's own
// rules before it can be sent, and checked again by the background, the VTA and
// the ballot box.

import { useEffect, useMemo, useRef, useState } from "react";

import {
  ballotOf,
  ballotRefusal,
  readPresentationWarning,
  rollCredentialWarning,
  rollPartyName,
  rollPartyWords,
  shownLines,
  shownName,
  shownText,
  textReleaseWarning,
  type ElectionAnswer,
  type RollCredential,
} from "@openvtc/pnm-core/vtc";

import { CONSENT_KEEPALIVE_PORT, type PageElectionView, type UncheckedReceipt } from "./bridge-protocol.js";
import {
  CAST_STEPS,
  ELECTION_CONSENT_PREFIX,
  ELECTION_PROGRESS_PREFIX,
  electionName,
  type CastProgress,
  type CastStep,
  type ElectionConsentView,
  type RefusedReceipt,
} from "./elections-page.js";
import type { RememberedVote } from "./remembered-votes.js";
import { requestOriginPermission } from "./host-permissions.js";
import { Did } from "./ui.js";

function originHost(o: string): string {
  try {
    return new URL(o).host;
  } catch {
    return o;
  }
}

function when(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? "a time that cannot be read" : d.toLocaleString();
}

const label: React.CSSProperties = {
  fontSize: 10.5,
  fontWeight: 700,
  letterSpacing: 0.6,
  textTransform: "uppercase",
  color: "var(--w-muted)",
  marginBottom: 4,
};

const card: React.CSSProperties = {
  border: "1px solid var(--w-line)",
  borderRadius: 6,
  padding: 10,
  background: "var(--w-raised)",
};

const warn: React.CSSProperties = {
  ...card,
  borderColor: "var(--w-warn, #b7791f)",
  lineHeight: 1.45,
};

const primary: React.CSSProperties = {
  padding: "8px 18px",
  fontSize: 13,
  fontWeight: 700,
  border: "none",
  borderRadius: 8,
  color: "var(--w-accent-ink)",
  background: "var(--w-accent)",
  cursor: "pointer",
};

const muted: React.CSSProperties = { color: "var(--w-muted)", lineHeight: 1.45, margin: 0 };

/** What a community wrote, on a line of its own under the wallet's word for what
 *  it is: never inside a sentence of the wallet's, and set apart from the text
 *  around it whichever way it is written. `text` is cut and cleaned already. */
function Theirs({ what, text, testId }: { what: string; text: string; testId?: string }) {
  return (
    <div data-testid={testId}>
      <div style={label}>{what}</div>
      <bdi style={{ display: "block", overflowWrap: "anywhere", whiteSpace: "pre-wrap" }}>{text}</bdi>
    </div>
  );
}

/** An election's title, or its id said to be only that. */
function titleOf(e: { title?: string; electionId: string }): string {
  return shownText(electionName({ ...e, title: shownText(e.title ?? "", 200) }), 200);
}

/** Which election, and whose: the title and the community's name. */
function Named({ title, communityName }: { title: string; communityName: string }) {
  return (
    <div style={{ ...card, display: "grid", gap: 6 }} data-testid="election-named">
      <Theirs what="The election" text={shownText(title, 200)} />
      <Theirs what="The community" text={shownName(communityName) || "(no name)"} />
    </div>
  );
}

/** What the community calls the party whose members vote, after the wallet's
 *  own words about it, which name it by its DID. */
function PartyName({ party }: { party: RollCredential }) {
  const name = rollPartyName(party);
  return name ? <Theirs what="The community calls that party" text={name} testId="election-party-name" /> : null;
}

/** `keepOpen`: the ballot window stays to show the cast (`consent-result.ts`). */
export type ElectionDecision = (d: { approved: boolean; ballot?: unknown; keepOpen?: boolean }) => void;

export function ElectionConsent({ consentId, decide }: { consentId: string; decide: ElectionDecision }) {
  const [view, setView] = useState<ElectionConsentView | null>(null);
  useEffect(() => {
    const key = `${ELECTION_CONSENT_PREFIX}${consentId}`;
    void chrome.storage.session.get(key).then((v: Record<string, unknown>) => {
      setView((v[key] as ElectionConsentView) ?? null);
    });
  }, [consentId]);

  if (!view) return <div style={{ padding: 20, fontSize: 13 }}>Loading…</div>;
  if (view.kind === "ticket") return <TicketWindow view={view} decide={decide} />;
  if (view.kind === "tickets") return <TicketsWindow view={view} decide={decide} />;
  if (view.kind === "disclose") return <DiscloseWindow view={view} decide={decide} />;
  if (view.kind === "ballot") return <BallotWindow consentId={consentId} view={view} decide={decide} />;
  if (view.kind === "check") return <CheckWindow view={view} done={() => decide({ approved: true })} />;
  return <CastWindow view={view} done={() => decide({ approved: true })} />;
}

/** How the election is run, as the community publishes it (VTI-VOT-090). */
export function Disclosure({ election }: { election: PageElectionView }) {
  const d = election.disclosure;
  // From the manifest: the community's disclosure has no member for it.
  const textRelease = textReleaseWarning(election.textReleaseThreshold);
  return (
    <div style={{ ...card, display: "grid", gap: 6 }} data-testid="election-disclosure">
      <div>
        Voting {when(election.votingOpensAt)} – {when(election.votingClosesAt)}
      </div>
      <Theirs
        what="Who the community says runs the ballot box"
        text={shownName(d.ballotBoxOperator) || "(no name)"}
        testId="election-operator"
      />
      <div>
        {d.boardVisibility === "public" ? "Anyone can read its board." : "Only the community and its auditors read its board."}
      </div>
      <div>
        {election.secrecy === "open"
          ? "Ballots are on the board as cast, under keys that do not name you."
          : "Ballots are encrypted until the election's trustees open them together."}{" "}
        {d.revote === "replace" ? "A later vote replaces an earlier one." : "You can vote only once."}
      </div>
      <div style={{ color: "var(--w-muted)" }}>
        You can prove how you voted, so this election cannot protect you against being made to vote a certain way.
      </div>
      {d.rollCredential && (
        <div data-testid="election-roll-credential">
          Only holders of a membership credential issued by <strong>{rollPartyWords(d.rollCredential)}</strong> vote.
          <PartyName party={d.rollCredential} />
        </div>
      )}
      {textRelease && (
        <div style={warn} data-testid="election-text-release">
          {textRelease}
        </div>
      )}
      {d.sameOperator && (
        <div style={warn} data-testid="election-same-operator">
          The same operator runs this community and its ballot box: together they could link your ticket to your
          ballot.
        </div>
      )}
    </div>
  );
}

function TicketWindow({ view, decide }: { view: Extract<ElectionConsentView, { kind: "ticket" }>; decide: ElectionDecision }) {
  return (
    <div style={{ padding: 20, fontSize: 13, display: "grid", gap: 14 }}>
      <strong style={{ fontSize: 14 }}>Take your ticket for this election?</strong>
      <Named title={titleOf(view.election)} communityName={view.communityName} />
      <div style={{ display: "grid", gap: 6 }}>
        {view.fromVote && (
          <p style={muted} data-testid="election-ticket-first">
            You need a ticket before you can vote. Take it now, and come back to vote later.
          </p>
        )}
        <p style={muted}>
          The community signs your ticket without seeing it, so it never knows which ballot is yours. Your
          ticket lets you vote once in this election.
        </p>
        <p style={muted}>
          Vote later rather than straight away: the community knows when it gave you your ticket, and the
          ballot box knows when your vote arrives.
        </p>
        <p style={muted}>Asked for by {originHost(view.origin)}.</p>
      </div>
      {view.presents && (
        <div style={warn} data-testid="election-ticket-presents">
          {rollCredentialWarning(view.presents)}
          <PartyName party={view.presents} />
        </div>
      )}
      <Disclosure election={view.election} />
      <div>
        <div style={label}>Your ticket is for</div>
        <div style={{ ...card, display: "grid", gap: 6 }}>
          <Did value={view.member} />
          <p style={{ ...muted, fontSize: 12 }} data-testid="election-ticket-identity">
            The community gives the ticket to this identity, so it knows you hold one. Your vote will not carry
            this identity: it goes with the blind ticket and a key made for that vote alone.
          </p>
        </div>
      </div>
      <div style={{ display: "flex", justifyContent: "flex-end", gap: 8, marginTop: 8 }}>
        <button autoFocus onClick={() => decide({ approved: false })} style={{ padding: "8px 16px", fontSize: 13 }}>
          Cancel
        </button>
        <button onClick={() => decide({ approved: true })} style={primary}>
          {view.presents ? "Show my membership and take my ticket" : "Take my ticket"}
        </button>
      </div>
    </div>
  );
}

/** Several tickets at once (a board's ideas): every election listed, with what
 *  claiming each presents, and one decision for them all. Each ticket is still
 *  asked for on its own, a pause apart, after the member agrees. */
/** Elections a batch asked for that the member cannot take: put to a party
 *  whose credential they do not hold. */
function NotEligibleList({ items }: { items: { election: PageElectionView; presents: RollCredential }[] }) {
  return (
    <div>
      <div style={label}>Not open to you</div>
      <ul style={{ ...card, margin: 0, paddingLeft: 28, display: "grid", gap: 4 }} data-testid="election-tickets-not-eligible">
        {items.map((e) => (
          <li key={e.election.electionId}>
            <bdi>{titleOf(e.election)}</bdi>
            <div style={{ ...muted, fontSize: 12 }}>For members of {rollPartyWords(e.presents)}</div>
            <PartyName party={e.presents} />
          </li>
        ))}
      </ul>
    </div>
  );
}

function TicketsWindow({ view, decide }: { view: Extract<ElectionConsentView, { kind: "tickets" }>; decide: ElectionDecision }) {
  const n = view.elections.length;
  const presenting = view.elections.filter((e) => e.presents);
  const notEligible = view.notEligible ?? [];
  if (n === 0) {
    return (
      <div style={{ padding: 20, fontSize: 13, display: "grid", gap: 14 }}>
        <strong style={{ fontSize: 14 }}>No tickets you can take</strong>
        <NotEligibleList items={notEligible} />
        <p style={muted}>
          {originHost(view.origin)} learns which of these are not open to you only if you let it.
        </p>
        <div style={{ display: "flex", justifyContent: "flex-end", gap: 8, marginTop: 8 }}>
          <button autoFocus onClick={() => decide({ approved: false })} style={{ padding: "8px 16px", fontSize: 13 }}>
            Close
          </button>
          <button onClick={() => decide({ approved: true })} style={primary}>
            Tell {originHost(view.origin)}
          </button>
        </div>
      </div>
    );
  }
  return (
    <div style={{ padding: 20, fontSize: 13, display: "grid", gap: 14 }}>
      <strong style={{ fontSize: 14 }}>
        Take your ticket{n === 1 ? "" : "s"} for {n === 1 ? "1 election" : `${n} elections`}?
      </strong>
      <Theirs what="The community" text={shownName(view.communityName) || "(no name)"} />
      <div style={{ display: "grid", gap: 6 }}>
        <p style={muted}>
          The community signs each ticket without seeing it, so it never knows which ballot is yours. Each ticket
          lets you vote once in its own election.
        </p>
        <p style={muted}>
          Your wallet asks for them one at a time, a few seconds apart. Vote later rather than straight away:{" "}
          the community knows when it gave you each ticket, and the ballot box knows when your vote arrives.
        </p>
        <p style={muted}>Asked for by {originHost(view.origin)}.</p>
      </div>
      {presenting.length > 0 && (
        <div style={{ display: "grid", gap: 6 }} data-testid="election-tickets-presents">
          {presenting.map((e) => (
            <div key={e.election.electionId} style={warn}>
              {rollCredentialWarning(e.presents!)}
              <PartyName party={e.presents!} />
              <Theirs what="The election" text={titleOf(e.election)} />
            </div>
          ))}
        </div>
      )}
      <div>
        <div style={label}>The elections</div>
        <ul style={{ ...card, margin: 0, paddingLeft: 28, display: "grid", gap: 4 }} data-testid="election-tickets-list">
          {view.elections.map((e) => (
            <li key={e.election.electionId}>
              <bdi>{titleOf(e.election)}</bdi>
              <div style={{ ...muted, fontSize: 12 }}>Voting closes {when(e.election.votingClosesAt)}</div>
            </li>
          ))}
        </ul>
      </div>
      {notEligible.length > 0 && <NotEligibleList items={notEligible} />}
      <div>
        <div style={label}>Your tickets are for</div>
        <div style={{ ...card, display: "grid", gap: 6 }}>
          <Did value={view.member} />
          <p style={{ ...muted, fontSize: 12 }}>
            The community gives each ticket to this identity, so it knows you hold them. Your votes will not
            carry this identity: each goes with its blind ticket and a key made for that vote alone.
          </p>
        </div>
      </div>
      <div style={{ display: "flex", justifyContent: "flex-end", gap: 8, marginTop: 8 }}>
        <button autoFocus onClick={() => decide({ approved: false })} style={{ padding: "8px 16px", fontSize: 13 }}>
          Cancel
        </button>
        <button onClick={() => decide({ approved: true })} style={primary}>
          {presenting.length > 0 ? `Show my membership and take ${n === 1 ? "my ticket" : `all ${n} tickets`}` : n === 1 ? "Take my ticket" : `Take all ${n} tickets`}
        </button>
      </div>
    </div>
  );
}

/** Present the member's membership credential just to read an election
 *  (VTI-VOT-015, VTI-VOT-016): asked before anything is shown, and only for the
 *  one party the election is said to be put to. */
function DiscloseWindow({ view, decide }: { view: Extract<ElectionConsentView, { kind: "disclose" }>; decide: ElectionDecision }) {
  if (view.notHeld) {
    return (
      <div style={{ padding: 20, fontSize: 13, display: "grid", gap: 14 }}>
        <strong style={{ fontSize: 14 }}>{originHost(view.origin)} asked to read an election</strong>
        <Named title={`election ${view.electionId}`} communityName={view.communityName} />
        <p style={muted} data-testid="election-disclose-not-held">
          It is put to the members of a party you hold no membership credential from, so there is nothing your
          wallet can show. {originHost(view.origin)} will be told you did not show a membership — the same answer
          it gets when someone chooses not to — so it does not learn which.
        </p>
        <div>
          <div style={label}>The party</div>
          <div style={card}>
            <Did value={view.memberOf} />
          </div>
        </div>
        <div style={{ display: "flex", justifyContent: "flex-end", marginTop: 8 }}>
          <button autoFocus onClick={() => decide({ approved: false })} style={primary}>
            Close
          </button>
        </div>
      </div>
    );
  }
  return (
    <div style={{ padding: 20, fontSize: 13, display: "grid", gap: 14 }}>
      <strong style={{ fontSize: 14 }}>Show your membership to read this election?</strong>
      <Named title={`election ${view.electionId}`} communityName={view.communityName} />
      <div style={warn} data-testid="election-disclose-warning">
        {readPresentationWarning(view.memberOf)}
      </div>
      <div>
        <div style={label}>The membership shown</div>
        <div style={{ ...card, display: "grid", gap: 6 }}>
          <Did value={view.memberOf} />
          <p style={{ ...muted, fontSize: 12 }}>
            Your agent presents only a credential this party issued you, as <Did value={view.member} />.
          </p>
        </div>
      </div>
      <p style={muted}>Asked for by {originHost(view.origin)}.</p>
      <div style={{ display: "flex", justifyContent: "flex-end", gap: 8, marginTop: 8 }}>
        <button autoFocus onClick={() => decide({ approved: false })} style={{ padding: "8px 16px", fontSize: 13 }}>
          Cancel
        </button>
        <button onClick={() => decide({ approved: true })} style={primary}>
          Show my membership
        </button>
      </div>
    </div>
  );
}

type Given = Record<string, Omit<ElectionAnswer, "question">>;

type BallotView = Extract<ElectionConsentView, { kind: "ballot" }>;

/** Where the ballot window is: asking to reach the ballot box, saying this
 *  wallet voted already, taking the ballot, or showing the cast. */
type Stage = "reach" | "voted" | "form" | "progress";

function BallotWindow({ consentId, view, decide }: { consentId: string; view: BallotView; decide: ElectionDecision }) {
  const [reachable, setReachable] = useState(!view.needsReach);
  const [stage, setStage] = useState<Stage>(view.voted || view.sending ? "voted" : view.needsReach ? "reach" : "form");
  const boxHost = originHost(view.boxOrigin);

  return (
    <div style={{ padding: 20, fontSize: 13, display: "grid", gap: 14 }}>
      <strong style={{ fontSize: 14 }}>Your vote in this election</strong>
      <Named title={titleOf(view.election)} communityName={view.communityName} />
      {stage === "voted" && view.sending && <SendingView close={() => decide({ approved: false })} />}
      {stage === "voted" && view.voted && !view.sending && (
        <VotedView
          view={view}
          voted={view.voted}
          change={() => setStage(reachable ? "form" : "reach")}
          close={() => decide({ approved: false })}
        />
      )}
      {stage === "reach" && (
        <ReachView
          boxOrigin={view.boxOrigin}
          granted={() => {
            setReachable(true);
            setStage("form");
          }}
          cancel={() => decide({ approved: false })}
        />
      )}
      {stage === "form" && (
        <BallotForm
          view={view}
          cancel={() => decide({ approved: false })}
          cast={(ballot) => {
            setStage("progress");
            decide({ approved: true, ballot, keepOpen: true });
          }}
        />
      )}
      {stage === "progress" && (
        <CastProgressView consentId={consentId} boxHost={boxHost} />
      )}
    </div>
  );
}

function whenAt(at: number): string {
  return new Date(at).toLocaleString();
}

/** A remembered vote's day (`YYYY-MM-DD`), as the browser writes a date. */
function dayWords(on: string): string {
  const [y, m, d] = on.split("-").map(Number);
  return new Date(y!, m! - 1, d!).toLocaleDateString();
}

const OUTCOME_WORDS: Record<string, string> = {
  replaced: "the ballot box replaced your earlier vote with it",
  votedBefore: "the ballot box holds an earlier vote of yours",
  unreliable: "the ballot box took it, but your agent did not accept the receipt",
};

/** "counted (board entry 4)" / "replaced your earlier vote (board entry 4)". */
function outcomeWords(v: { status: string; leafIndex?: number }): string {
  const what = OUTCOME_WORDS[v.status] ?? "the ballot box counted it";
  return `${what}${v.leafIndex !== undefined ? ` (board entry ${v.leafIndex})` : ""}`;
}

/** {@link outcomeWords} as the ballot box's own answer: "it counted it (board entry 4)". */
function answered(v: { status: string; leafIndex?: number }): string {
  return outcomeWords(v).replace(/^the ballot box/, "it");
}

/** What follows a failed cast's own words: nothing where voting again would be refused too. */
function whatNext(failed: { unsure?: true; again?: true }): string {
  return failed.unsure ? UNSURE : failed.again ? "You can vote again from the community’s portal." : "";
}
const UNSURE =
  "The ballot box may have it all the same. You can vote again from the community’s portal: the ballot box never counts one ticket twice.";

function VotedView({
  view,
  voted,
  change,
  close,
}: {
  view: BallotView;
  voted: RememberedVote;
  change: () => void;
  close: () => void;
}) {
  if (voted.status === "sent") return <MaybeVotedView view={view} on={voted.on} again={change} close={close} />;
  return (
    <>
      <div style={{ ...card, display: "flex", gap: 10, alignItems: "flex-start" }} data-testid="election-voted">
        <Badge state="done" />
        <div style={{ display: "grid", gap: 4 }}>
          <strong>{voted.status === "votedBefore" ? "You have voted in this election already" : `You voted on ${dayWords(voted.on)}`}</strong>
          {/* The wallet does not remember whether the receipt was checked. */}
          <span style={muted}>The ballot box said that {answered(voted)}.</span>
        </div>
      </div>
      {view.canRevote ? (
        <p style={muted}>
          This election lets a later vote replace an earlier one. Change your vote and the ballot box counts only the
          new one.
        </p>
      ) : (
        <p style={muted} data-testid="election-no-revote">
          {view.election.disclosure.revote === "replace"
            ? "Voting in this election is not open now, so your vote cannot be changed."
            : "This election does not let you change a vote once it is cast."}
        </p>
      )}
      <p style={{ ...muted, fontSize: 11.5 }}>
        This is what this browser&rsquo;s wallet remembers. The community is not told whether you voted.
      </p>
      <div style={{ display: "flex", justifyContent: "flex-end", gap: 8, marginTop: 8 }}>
        <button autoFocus onClick={close} style={view.canRevote ? { padding: "8px 16px", fontSize: 13 } : primary}>
          Close
        </button>
        {view.canRevote && (
          <button onClick={change} style={primary} data-testid="election-change-vote">
            Change my vote
          </button>
        )}
      </div>
    </>
  );
}

/** The wallet is sending a vote in this election now. */
function SendingView({ close }: { close: () => void }) {
  return (
    <>
      <div style={{ ...warn, display: "grid", gap: 4 }} role="status" data-testid="election-sending">
        <strong>Your wallet is sending a vote of yours in this election now</strong>
        <span>It sends one vote at a time. Close this window and look again in a minute, from the community&rsquo;s portal.</span>
      </div>
      <div style={{ display: "flex", justifyContent: "flex-end", marginTop: 8 }}>
        <button autoFocus onClick={close} style={primary}>
          Close
        </button>
      </div>
    </>
  );
}

/** A vote went out, or was about to, and no answer is known: said before another
 *  one can be filled in. */
function MaybeVotedView({ view, on, again, close }: { view: BallotView; on: string; again: () => void; close: () => void }) {
  return (
    <>
      <div style={{ ...warn, display: "grid", gap: 4 }} role="alert" data-testid="election-maybe-voted">
        <strong>A vote of yours from {dayWords(on)} may be in the ballot box</strong>
        <span>
          Your wallet was sending it and does not know what the ballot box answered. If you have just cast it, close this
          window and look again in a minute.
        </span>
      </div>
      <p style={muted}>
        {!view.canRevote
          ? "Voting in this election is not open now."
          : view.election.disclosure.revote === "replace"
            ? "You can vote again. This election lets a later vote replace an earlier one, so the ballot box counts only the new one."
            : "You can vote again in case it did not arrive. If it did, the ballot box keeps that vote and refuses the new one: this election does not let you change a vote."}
      </p>
      <p style={{ ...muted, fontSize: 11.5 }}>
        This is what this browser&rsquo;s wallet remembers. The community is not told whether you voted.
      </p>
      <div style={{ display: "flex", justifyContent: "flex-end", gap: 8, marginTop: 8 }}>
        <button autoFocus onClick={close} style={view.canRevote ? { padding: "8px 16px", fontSize: 13 } : primary}>
          Close
        </button>
        {view.canRevote && (
          <button onClick={again} style={primary} data-testid="election-vote-again">
            Vote again
          </button>
        )}
      </div>
    </>
  );
}

function ReachView({ boxOrigin, granted, cancel }: { boxOrigin: string; granted: () => void; cancel: () => void }) {
  const [refused, setRefused] = useState(false);
  return (
    <>
      <div style={{ ...card, display: "grid", gap: 8 }} data-testid="election-needs-reach">
        <strong>One thing first</strong>
        <p style={muted}>
          To vote, your wallet sends your ballot straight to the ballot box at <strong>{originHost(boxOrigin)}</strong>.
          Allow the wallet to reach it.
        </p>
        <p style={{ ...muted, fontSize: 11.5 }}>
          Your browser asks you to confirm. The wallet reaches only this one site for it, and you can take the
          permission back from the wallet&rsquo;s popup at any time.
        </p>
      </div>
      {refused && (
        <p style={{ ...muted, color: "var(--w-danger)" }} role="status">
          The wallet was not allowed to reach {originHost(boxOrigin)}, so it cannot send your ballot. Allow it to vote.
        </p>
      )}
      <div style={{ display: "flex", justifyContent: "flex-end", gap: 8, marginTop: 8 }}>
        <button onClick={cancel} style={{ padding: "8px 16px", fontSize: 13 }}>
          Cancel
        </button>
        <button
          autoFocus
          style={primary}
          data-testid="election-allow-box"
          onClick={() => {
            // First statement of the click: the browser asks only while the
            // gesture is live (`host-permissions.ts`).
            void requestOriginPermission(boxOrigin).then((ok) => (ok ? granted() : setRefused(true)));
          }}
        >
          Allow
        </button>
      </div>
    </>
  );
}

function BallotForm({
  view,
  cancel,
  cast,
}: {
  view: BallotView;
  cancel: () => void;
  cast: (ballot: ReturnType<typeof ballotOf>) => void;
}) {
  const [given, setGiven] = useState<Given>({});
  const ballot = useMemo(() => ballotOf(view.manifest, view.manifestDigest, given), [view, given]);
  const problem = ballotRefusal(view.manifest, view.manifestDigest, ballot);
  const set = (key: string, answer: Omit<ElectionAnswer, "question"> | undefined) =>
    setGiven((g) => {
      const next = { ...g };
      if (answer === undefined) delete next[key];
      else next[key] = answer;
      return next;
    });
  const minutesSinceTicket =
    view.ticketTakenAt !== undefined ? Math.max(0, Math.floor((Date.now() - view.ticketTakenAt) / 60000)) : undefined;

  return (
    <>
      <p style={muted}>
        Only your wallet sees your choices. Your agent seals them under a key made for this vote alone, and the
        wallet sends them straight to the ballot box at {originHost(view.boxOrigin)} — never through{" "}
        the community — within 20 seconds.
      </p>
      {view.voted && (
        <p style={muted} data-testid="election-replacing">
          {view.voted.status !== "sent"
            ? `This vote replaces the one you cast on ${dayWords(view.voted.on)}.`
            : view.election.disclosure.revote === "replace"
              ? `If your vote from ${dayWords(view.voted.on)} arrived, this one replaces it.`
              : `If your vote from ${dayWords(view.voted.on)} arrived, that one counts and this one is refused.`}
        </p>
      )}
      {minutesSinceTicket !== undefined && (
        <div style={warn} data-testid="election-recent-ticket">
          You took your ticket{" "}
          {minutesSinceTicket < 1
            ? "just now"
            : `${minutesSinceTicket} minute${minutesSinceTicket === 1 ? "" : "s"} ago`}
          . Voting this
          soon after lets the community and the ballot box pair your ticket with your vote by time. Close this
          window and vote later to avoid that.
        </div>
      )}
      <Disclosure election={view.election} />
      {view.election.description && (
        <div style={card}>
          <Theirs what="What the community says of it" text={shownLines(view.election.description, 8192)} />
        </div>
      )}
      {view.election.questions.map((q) => {
        const m = view.manifest.questions.find((x) => x.key === q.key);
        return (
          <fieldset key={q.key} style={{ ...card, display: "grid", gap: 6, margin: 0 }} data-testid={`question-${q.key}`}>
            <legend style={{ fontWeight: 700, padding: "0 4px" }}>
              {wordsOr(q.text, q.key, "text", 2048)}
              {q.optional ? <span style={{ color: "var(--w-muted)", fontWeight: 400 }}> (optional)</span> : null}
            </legend>
            {m && <QuestionInput question={m} answer={given[q.key]} onChange={(a) => set(q.key, a)} />}
          </fieldset>
        );
      })}
      {problem && (
        <p style={{ ...muted, color: "var(--w-danger, #c53030)" }} role="status" data-testid="ballot-problem">
          {problem}
        </p>
      )}
      <div>
        <div style={label}>Your ticket</div>
        <div style={{ ...card, display: "grid", gap: 6 }}>
          <Did value={view.member} />
          <p style={{ ...muted, fontSize: 12 }} data-testid="election-ticket-explainer">
            Your ticket was taken as this identity. Your vote is sent with that blind ticket and a key made for this
            vote alone: it does not carry this identity, and neither the community nor the ballot box can tell
            it is yours.
          </p>
        </div>
      </div>
      <div style={{ display: "flex", justifyContent: "flex-end", gap: 8, marginTop: 8 }}>
        <button autoFocus onClick={cancel} style={{ padding: "8px 16px", fontSize: 13 }}>
          Cancel
        </button>
        <button
          onClick={() => cast(ballot)}
          style={{ ...primary, opacity: problem ? 0.5 : 1 }}
          disabled={problem !== null}
          data-testid="ballot-cast"
        >
          Cast my vote
        </button>
      </div>
    </>
  );
}

type StepState = "pending" | "active" | "done" | "failed";

/** A step's mark: a hollow ring, a pulsing ring, a check, or a cross. */
function Badge({ state }: { state: StepState }) {
  const size = 20;
  const base: React.CSSProperties = {
    flex: "0 0 auto",
    width: size,
    height: size,
    borderRadius: "50%",
    display: "inline-flex",
    alignItems: "center",
    justifyContent: "center",
    fontSize: 12,
    fontWeight: 800,
    lineHeight: 1,
    boxSizing: "border-box",
  };
  if (state === "done") {
    return (
      <span className="w-step-done" style={{ ...base, background: "var(--w-ok)", color: "var(--w-surface)" }} aria-label="done">
        ✓
      </span>
    );
  }
  if (state === "failed") {
    return (
      <span style={{ ...base, background: "var(--w-danger)", color: "var(--w-surface)" }} aria-label="failed">
        ✕
      </span>
    );
  }
  if (state === "active") {
    return (
      <span
        className="w-step-active"
        style={{ ...base, border: "2px solid var(--w-accent)", background: "var(--w-accent-soft)" }}
        aria-label="in progress"
      >
        <span style={{ width: 6, height: 6, borderRadius: "50%", background: "var(--w-accent)" }} />
      </span>
    );
  }
  return <span style={{ ...base, border: "2px solid var(--w-line)" }} aria-label="to do" />;
}

function stepWords(step: CastStep, boxHost: string): string {
  switch (step) {
    case "check":
      return "Checking your ballot against the election’s rules";
    case "seal":
      return "Your agent seals your ballot with a one-time key";
    case "wait":
      return "Waiting a few seconds so your vote can’t be timed to your ticket";
    case "send":
      return `Sending it straight to the ballot box at ${boxHost}`;
    case "receipt":
      return "The ballot box answered — your agent checks its signed receipt";
  }
}

/** Each step's state, from the background's last report. A `wait` past its end
 *  is the post under way: the two run in one offscreen call. A receipt the
 *  agent has not checked is still to do when the rest is done. */
export function castStepStates(p: CastProgress | null, now: number): Record<CastStep, StepState> {
  const out = Object.fromEntries(CAST_STEPS.map((s) => [s, "pending"])) as Record<CastStep, StepState>;
  if (!p) {
    out.check = "active";
    return out;
  }
  if (p.phase === "done") {
    for (const s of CAST_STEPS) out[s] = "done";
    if (p.receiptNotChecked !== undefined) out.receipt = "pending";
    return out;
  }
  let at: CastStep = p.step;
  if (p.phase === "running" && at === "wait" && p.waitUntil !== undefined && now >= p.waitUntil) at = "send";
  const i = CAST_STEPS.indexOf(at);
  CAST_STEPS.forEach((s, j) => {
    out[s] = j < i ? "done" : j === i ? (p.phase === "failed" ? "failed" : "active") : "pending";
  });
  return out;
}

function CastProgressView({ consentId, boxHost }: { consentId: string; boxHost: string }) {
  const [progress, setProgress] = useState<CastProgress | null>(null);
  const [now, setNow] = useState(() => Date.now());
  const finished = progress?.phase === "done" || progress?.phase === "failed";

  // The background writes each step to session storage; read what is there and
  // follow it.
  useEffect(() => {
    const key = `${ELECTION_PROGRESS_PREFIX}${consentId}`;
    const isProgress = (v: unknown): v is CastProgress => !!v && typeof v === "object";
    const onChanged = (changes: Record<string, { newValue?: unknown }>, area: string) => {
      const v = area === "session" && key in changes ? changes[key]!.newValue : undefined;
      if (!isProgress(v)) return;
      setProgress(v);
      setNow(Date.now());
    };
    chrome.storage.onChanged?.addListener(onChanged);
    // What was written before the listener: never over a later change.
    void chrome.storage.session.get(key).then((got: Record<string, unknown>) => {
      const v = got[key];
      if (isProgress(v)) setProgress((p) => p ?? v);
    });
    return () => chrome.storage.onChanged?.removeListener(onChanged);
  }, [consentId]);

  // Starts the service worker if it has stopped while the cast is under way.
  // What keeps it awake is its hold on this window (`consent-window.ts`).
  const port = useRef<chrome.runtime.Port | null>(null);
  useEffect(() => {
    if (finished) return;
    try {
      port.current = chrome.runtime.connect?.({ name: CONSENT_KEEPALIVE_PORT }) ?? null;
    } catch {
      port.current = null;
    }
    return () => {
      try {
        port.current?.disconnect();
      } catch {
        // Already gone.
      }
      port.current = null;
    };
  }, [finished]);

  // The countdown.
  const waiting = progress?.phase === "running" && progress.step === "wait" && progress.waitUntil !== undefined;
  useEffect(() => {
    if (!waiting) return;
    const t = setInterval(() => setNow(Date.now()), 250);
    return () => clearInterval(t);
  }, [waiting]);

  const states = castStepStates(progress, now);
  const secondsLeft =
    progress?.phase === "running" && progress.waitUntil !== undefined
      ? Math.max(0, Math.ceil((progress.waitUntil - now) / 1000))
      : undefined;

  return (
    <>
      <ol style={{ listStyle: "none", margin: 0, padding: 0, display: "grid", gap: 10 }} data-testid="cast-progress">
        {CAST_STEPS.map((s) => (
          <li
            key={s}
            data-step={s}
            data-state={states[s]}
            style={{
              display: "flex",
              gap: 10,
              alignItems: "center",
              color: states[s] === "pending" ? "var(--w-muted)" : "var(--w-text)",
              fontWeight: states[s] === "active" ? 700 : 400,
            }}
          >
            <Badge state={states[s]} />
            <span>
              {stepWords(s, boxHost)}
              {s === "wait" && states[s] === "active" && secondsLeft !== undefined && (
                <span style={{ color: "var(--w-accent)", fontVariantNumeric: "tabular-nums" }} data-testid="cast-countdown">
                  {" "}
                  — {secondsLeft}s
                </span>
              )}
            </span>
          </li>
        ))}
      </ol>
      {progress?.phase === "done" && progress.receiptRefused !== undefined && (
        <RefusedReceiptNote refused={progress.receiptRefused} />
      )}
      {progress?.phase === "done" && progress.receiptRefused === undefined && (
        <div
          style={{
            ...(progress.receiptNotChecked === undefined
              ? { ...card, borderColor: "var(--w-ok)", background: "var(--w-ok-soft)" }
              : warn),
            display: "grid",
            gap: 6,
          }}
          data-testid="election-cast-ok"
        >
          <strong style={{ fontSize: 14 }}>
            {progress.receiptNotChecked === undefined ? "Your vote is in" : "Your vote was sent"}
          </strong>
          <span>
            {/* Without a checked receipt, what became of the vote is only what the ballot box says. */}
            At {whenAt(progress.at)},{" "}
            {progress.receiptNotChecked === undefined
              ? `${outcomeWords(progress)}. Your agent keeps its signed receipt.`
              : `the ballot box answered that ${answered(progress)}.`}{" "}
            The community was not told.
          </span>
          {progress.receiptNotChecked !== undefined && (
            <>
              <span style={muted} data-testid="election-receipt-not-checked">
                Your agent has not checked the ballot box&rsquo;s receipt. The ballot box says that it counted your vote: you
                need not vote again.
              </span>
              <Theirs what="What your agent said" text={shownText(progress.receiptNotChecked, 1000)} />
            </>
          )}
        </div>
      )}
      {progress?.phase === "failed" && (
        <div style={{ ...card, borderColor: "var(--w-danger)", background: "var(--w-danger-soft)", display: "grid", gap: 6 }} data-testid="election-cast-failed">
          <strong style={{ fontSize: 14 }}>{progress.unsure ? "Your vote may not have been cast" : "Your vote was not cast"}</strong>
          <span>
            {shownText(progress.error, 1000)} {whatNext(progress)}
          </span>
        </div>
      )}
      {!finished && (
        <p style={{ ...muted, fontSize: 11.5 }}>You can close this window: your vote goes on without it.</p>
      )}
      <div style={{ display: "flex", justifyContent: "flex-end" }}>
        <button autoFocus={finished} onClick={() => window.close()} style={finished ? primary : { padding: "8px 16px", fontSize: 13 }}>
          Close
        </button>
      </div>
    </>
  );
}

type ManifestQuestion = BallotView["manifest"]["questions"][number];

/** What an option or a question is called, or its key, said to be only that: a
 *  key is not what the election calls it, and may read as something else. */
function wordsOr(text: string | undefined, key: string, what: "label" | "text", max: number) {
  const words = shownText(text ?? "", max);
  return words ? (
    <bdi style={{ overflowWrap: "anywhere" }}>{words}</bdi>
  ) : (
    <span>
      “<bdi>{shownName(key)}</bdi>” (its key: the election gives it no {what})
    </span>
  );
}

function optionText(o: { key: string; label?: string }) {
  return wordsOr(o.label, o.key, "label", 512);
}

function QuestionInput({
  question: q,
  answer,
  onChange,
}: {
  question: ManifestQuestion;
  answer: Omit<ElectionAnswer, "question"> | undefined;
  onChange: (a: Omit<ElectionAnswer, "question"> | undefined) => void;
}) {
  switch (q.type) {
    case "choice": {
      const picked = answer?.choice ?? [];
      const single = q.maxSelections === 1;
      return (
        <>
          {q.options.map((o) => (
            <label key={o.key} style={{ display: "flex", gap: 8, alignItems: "center" }}>
              <input
                type={single ? "radio" : "checkbox"}
                name={`q-${q.key}`}
                checked={picked.includes(o.key)}
                onChange={(e) => {
                  const next = single
                    ? [o.key]
                    : e.target.checked
                      ? [...picked, o.key]
                      : picked.filter((k) => k !== o.key);
                  onChange(next.length ? { choice: next } : undefined);
                }}
              />
              {optionText(o)}
            </label>
          ))}
          {!single && (
            <span style={{ color: "var(--w-muted)" }}>
              Choose {q.minSelections === q.maxSelections ? q.minSelections : `${q.minSelections}–${q.maxSelections}`}.
            </span>
          )}
        </>
      );
    }
    case "ranking": {
      const ranked = answer?.ranking ?? [];
      return (
        <>
          <span style={{ color: "var(--w-muted)" }}>
            Click options in your order of preference{q.partial ? "; you need not rank them all" : ""}. Click again to
            remove one.
          </span>
          {q.options.map((o) => {
            const at = ranked.indexOf(o.key);
            return (
              <button
                key={o.key}
                type="button"
                onClick={() => {
                  const next = at >= 0 ? ranked.filter((k) => k !== o.key) : [...ranked, o.key];
                  onChange(next.length ? { ranking: next } : undefined);
                }}
                style={{ textAlign: "left", padding: "6px 8px", fontSize: 13 }}
                aria-pressed={at >= 0}
              >
                <strong style={{ display: "inline-block", width: 22 }}>{at >= 0 ? `${at + 1}.` : "–"}</strong>
                {optionText(o)}
              </button>
            );
          })}
        </>
      );
    }
    case "score": {
      const scores = answer?.scores ?? {};
      const values: number[] = [];
      for (let v = q.min; v <= q.max && values.length <= 101; v++) values.push(v);
      return (
        <>
          {q.options.map((o) => (
            <label key={o.key} style={{ display: "flex", gap: 8, alignItems: "center", justifyContent: "space-between" }}>
              {optionText(o)}
              <select
                value={scores[o.key] ?? ""}
                onChange={(e) => {
                  const next = { ...scores };
                  if (e.target.value === "") delete next[o.key];
                  else next[o.key] = Number(e.target.value);
                  onChange(Object.keys(next).length ? { scores: next } : undefined);
                }}
              >
                <option value="">—</option>
                {values.map((v) => (
                  <option key={v} value={v}>
                    {v}
                  </option>
                ))}
              </select>
            </label>
          ))}
        </>
      );
    }
    case "text":
      return (
        <textarea
          rows={3}
          value={answer?.text ?? ""}
          onChange={(e) => onChange(e.target.value === "" ? undefined : { text: e.target.value })}
          placeholder={`At most ${q.maxLength} characters`}
        />
      );
    default:
      return <span>This wallet cannot answer this kind of question.</span>;
  }
}

/** Votes whose receipts the agent keeps and has not checked. */
function UncheckedNote({ unchecked }: { unchecked: UncheckedReceipt[] }) {
  const votes = (of: UncheckedReceipt[]) =>
    `${of.length === 1 ? "one vote" : `${of.length} votes`} of yours (board ${of.length === 1 ? "entry" : "entries"} ${of.map((u) => u.leafIndex ?? "unknown").join(", ")})`;
  const gone = unchecked.filter((u) => u.onBoard === false);
  const rest = unchecked.filter((u) => u.onBoard !== false);
  const later = rest.filter((u) => !u.final);
  const final = rest.filter((u) => u.final);
  const it = (of: UncheckedReceipt[]) => (of.length === 1 ? "it" : "them");
  const held = (of: UncheckedReceipt[]) =>
    of.every((u) => u.onBoard) ? "The board does hold what it names." : `This does not show whether the board holds ${it(of)}.`;
  return (
    <>
      {gone.length > 0 && (
        <div style={warn} role="alert" data-testid="election-check-unchecked-missing">
          The ballot box gave a receipt for {votes(gone)}, and the board the community kept does not hold what it names.
          Your agent could not check the receipt itself. Raise it with the community now: your agent deletes receipts 30
          days after voting closes.
        </div>
      )}
      {later.length > 0 && (
        <div style={warn} data-testid="election-check-unchecked">
          Your agent keeps the ballot box&rsquo;s receipt for {votes(later)}, but could not check its signature.{" "}
          {held(later)} Check again later; if voting was closed early, once its planned closing time has passed. If this still
          stands then, raise it with the community: your agent keeps the receipt until 30 days after voting closes.
        </div>
      )}
      {final.length > 0 && (
        <div style={warn} data-testid="election-check-unchecked-final">
          Your agent keeps the ballot box&rsquo;s receipt for {votes(final)}, but it is signed with a key your agent did not
          find with the ballot box, also after voting closed. So it is no evidence, and checking again will not change that.{" "}
          {held(final)} Raise it with the community now: your agent keeps the receipt until 30 days after voting closes.
        </div>
      )}
    </>
  );
}

/** A vote checked after close against the head the community kept
 *  (VTI-VOT-053). A cast the head omits is said plainly, first and in the
 *  warning colour: the ballot box admitted it and the community's board does
 *  not hold it. */
function CheckWindow({ view, done }: { view: Extract<ElectionConsentView, { kind: "check" }>; done: () => void }) {
  const o = view.outcome;
  const missing = o.ok && !o.none ? o.receipts.filter((r) => r.status !== "included") : [];
  const heading = !o.ok
    ? "Your vote in this election could not be checked"
    : o.none
      ? "No vote of yours to check in this election"
      : missing.length > 0 || o.unchecked?.some((u) => u.onBoard === false)
        ? "Your vote is missing from this election's board"
        : o.unchecked
          ? "A receipt for your vote in this election could not be checked"
          : "Your vote in this election is on the board";
  return (
    <div style={{ padding: 20, fontSize: 13, display: "grid", gap: 14 }}>
      <strong style={{ fontSize: 14 }}>{heading}</strong>
      {o.ok && !o.none && o.notHeld && (
        <div style={warn} role="alert" data-testid="election-check-not-held">
          Not checked: whether this is the election you voted in. Your wallet does not know which one that was, so it
          cannot tell whether the community still shows the same. Look whether its title is the one you know.
        </div>
      )}
      <Named title={view.electionTitle} communityName={view.communityName} />
      {!o.ok ? (
        <p style={muted} data-testid="election-check-failed">
          {shownText(o.error, 1000)}
        </p>
      ) : o.none ? (
        <p style={muted} data-testid="election-check-none">
          Your agent keeps no receipt for this election: no vote was cast through it, it did not accept the receipt, or
          its receipts were cleared 30 days after voting closed.
        </p>
      ) : (
        <>
          {missing.length > 0 && (
            <div style={warn} role="alert" data-testid="election-check-missing">
              The ballot box admitted {missing.length === 1 ? "a vote" : `${missing.length} votes`} of yours (board{" "}
              {missing.length === 1 ? "entry" : "entries"} {missing.map((r) => r.leafIndex).join(", ")}) that the board{" "}
              the community kept does not hold. Your agent keeps the receipt as evidence: raise it with{" "}
              the community.
            </div>
          )}
          {o.unchecked && <UncheckedNote unchecked={o.unchecked} />}
          {o.receipts.length > 0 && (
            <ul style={{ ...card, margin: 0, paddingLeft: 28, display: "grid", gap: 4 }} data-testid="election-check-receipts">
              {o.receipts.map((r) => (
                <li key={r.leafIndex}>
                  Board entry {r.leafIndex}: {r.status === "included" ? "in the board" : <strong>not in the board</strong>}
                </li>
              ))}
            </ul>
          )}
          <p style={muted}>
            {o.closedEarly && !o.deleted ? "Voting was closed early. " : ""}Checked against the board&rsquo;s head{" "}
            {o.deleted ? "the community kept last, " : o.closedEarly ? "" : "from the close, "}of {whenAt(o.takenAt)} (
            {o.treeSize} entries){o.deleted ? ", from the record it keeps of an election whose board was deleted" : ""}.
            {o.closedEarly && o.deleted ? " This head is from before the planned end of voting." : ""}
            {o.untold ? " Your wallet cannot tell whether that is the last head of the board." : ""}
            Where your vote sits came from the ballot box itself. The community saw your agent read the election, as
            whenever you open it, and was not told why.
          </p>
        </>
      )}
      <div style={{ display: "flex", justifyContent: "flex-end" }}>
        <button autoFocus onClick={done} style={primary}>
          Done
        </button>
      </div>
    </div>
  );
}

/** The ballot box answered, and the agent did not accept its receipt. */
function RefusedReceiptNote({ refused }: { refused: RefusedReceipt }) {
  const save = () => {
    const url = URL.createObjectURL(new Blob([JSON.stringify(refused.receipt, null, 2)], { type: "application/json" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = "vote-receipt.json";
    a.click();
    URL.revokeObjectURL(url);
  };
  return (
    <div style={{ ...warn, display: "grid", gap: 6 }} role="alert" data-testid="election-receipt-refused">
      <strong style={{ fontSize: 14 }}>Your vote was sent, but its receipt was not accepted</strong>
      <span>
        The ballot box answered that it took your vote. Your agent did not accept the receipt, so your wallet cannot show
        that the vote counts. It does not send the vote again. Ask the community about it.
      </span>
      <Theirs what="What your agent said" text={shownText(refused.said, 1000)} />
      <span>
        Neither your wallet nor your agent keeps this receipt. You can save it. Who reads the file learns where your vote
        is on the board.
      </span>
      <div>
        <button onClick={save} style={{ padding: "8px 16px", fontSize: 13 }}>
          Save the receipt
        </button>
      </div>
    </div>
  );
}

function CastWindow({ view, done }: { view: Extract<ElectionConsentView, { kind: "cast" }>; done: () => void }) {
  const o = view.outcome;
  return (
    <div style={{ padding: 20, fontSize: 13, display: "grid", gap: 14 }}>
      <strong style={{ fontSize: 14 }}>{o.ok || o.receiptRefused ? "You voted in this election" : o.unsure ? "Your vote in this election may not have been cast" : "Your vote in this election was not cast"}</strong>
      <Named title={view.electionTitle} communityName={view.communityName} />
      {o.ok ? (
        <p style={muted} data-testid="election-cast-ok">
          The ballot box {o.status === "replaced" ? "replaced your earlier vote with this one" : "counted your vote"}
          {o.leafIndex !== undefined ? ` (board entry ${o.leafIndex})` : ""}, and your agent keeps its signed receipt.{" "}
          The community was not told.
        </p>
      ) : o.receiptRefused ? (
        <RefusedReceiptNote refused={o.receiptRefused} />
      ) : (
        <p style={muted} data-testid="election-cast-failed">
          {shownText(o.error, 1000)} {whatNext(o)}
        </p>
      )}
      <div style={{ display: "flex", justifyContent: "flex-end" }}>
        <button autoFocus onClick={done} style={primary}>
          Done
        </button>
      </div>
    </div>
  );
}
