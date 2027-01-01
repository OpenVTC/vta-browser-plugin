/// <reference types="chrome" />

// The votes this wallet remembers casting, in `chrome.storage.local`.
//
// Only what the wallet's windows show is kept: the day and the outcome, and
// which election it was. The receipts are the member's agent's to keep.

/** `chrome.storage.local` key prefix for a vote this wallet cast. Only the
 *  wallet's own windows are told of it; the page never is. */
export const ELECTION_VOTE_PREFIX = "election-vote:";

/** A vote this wallet cast: the day, how the ballot box answered, and in which
 *  election. Never a choice. */
export interface RememberedVote {
  /** The day in the browser's own time zone, `YYYY-MM-DD`. */
  on: string;
  /** The ballot box's outcome: `replaced` when it replaced an earlier vote; or
   *  `unreliable`, when the agent did not accept its receipt. `sent` until it has
   *  answered, or the note ends: the vote may be in or not. `votedBefore` when the
   *  ballot box refused it over a vote this wallet knows no outcome of. */
  status: VoteOutcome;
  /** The digest of the election the member voted in, which a check and a later
   *  vote are held to. Absent from a vote remembered by an earlier version. */
  manifestDigest?: string;
  /** For `sent` alone: when voting in that election closes, in milliseconds. The
   *  note ends {@link SENT_NOTE_GRACE_MS} later. */
  closesAt?: number;
  /** For `sent` alone: the vote with a known outcome that this one was to
   *  replace. It is what is remembered again once the note ends. */
  earlier?: RememberedVote;
}

/** How long after voting closed a vote noted as `sent` is still told of: for a
 *  browser clock that is ahead, and a member who looks just after the close. */
export const SENT_NOTE_GRACE_MS = 24 * 60 * 60 * 1000;

const OUTCOMES = ["counted", "replaced", "unreliable", "votedBefore", "sent"] as const;
export type VoteOutcome = (typeof OUTCOMES)[number];

/** `status` where the wallet has words for it, and `counted` for any other. */
export function outcomeToKeep(status: string): VoteOutcome {
  return OUTCOMES.find((o) => o === status) ?? "counted";
}

const DAY = /^\d{4}-\d{2}-\d{2}$/;

/** The day `at` falls on, in the browser's own time zone. */
export function dayOf(at: number): string {
  const d = new Date(at);
  const two = (n: number) => String(n).padStart(2, "0");
  return `${String(d.getFullYear()).padStart(4, "0")}-${two(d.getMonth() + 1)}-${two(d.getDate())}`;
}

/** What may be kept of a stored vote, whatever wrote it, or `undefined` where
 *  it is not one. Earlier versions stored the time, as `at`. */
export function rememberedVoteOf(stored: unknown): RememberedVote | undefined {
  const v = stored as { [K in keyof RememberedVote | "at"]?: unknown } | null | undefined;
  if (typeof v?.status !== "string") return undefined;
  const on = typeof v.on === "string" ? v.on : typeof v.at === "number" ? dayOf(v.at) : "";
  if (!DAY.test(on)) return undefined;
  const vote: RememberedVote = {
    on,
    status: outcomeToKeep(v.status),
    ...(typeof v.manifestDigest === "string" ? { manifestDigest: v.manifestDigest } : {}),
  };
  if (vote.status !== "sent") return vote;
  const earlier = rememberedVoteOf(v.earlier);
  return {
    ...vote,
    ...(typeof v.closesAt === "number" && Number.isFinite(v.closesAt) ? { closesAt: v.closesAt } : {}),
    ...(earlier && earlier.status !== "sent" ? { earlier } : {}),
  };
}

/** What `vote` still says at `now`: a note of a vote that was sent ends once its
 *  election is over, and leaves the earlier vote, if there was one. */
export function standingVote(vote: RememberedVote | undefined, now: number): RememberedVote | undefined {
  const over = vote?.status === "sent" && vote.closesAt !== undefined && now >= vote.closesAt + SENT_NOTE_GRACE_MS;
  return over ? vote.earlier : vote;
}

type VoteStorage = Pick<chrome.storage.StorageArea, "get" | "set" | "remove">;

/** The remembered votes in `area`. Made once, when the worker starts: records
 *  of another form are brought to this one then, and no vote is read or written
 *  before that is over. */
export class RememberedVotes {
  /** Settles once every record has this form. Never rejects: a read brings
   *  its record to this form, and the next start tries again. */
  readonly cleaned: Promise<void>;

  constructor(
    private readonly area: VoteStorage,
    private readonly now: () => number = Date.now,
  ) {
    this.cleaned = this.clean().catch((e: unknown) => {
      // eslint-disable-next-line no-console
      console.error("[pnm elections] could not clean the remembered votes", e instanceof Error ? e.message : String(e));
    });
  }

  private async clean(): Promise<void> {
    const all = await this.area.get(null);
    const set: Record<string, RememberedVote> = {};
    const gone: string[] = [];
    for (const [key, stored] of Object.entries(all)) {
      if (!key.startsWith(ELECTION_VOTE_PREFIX)) continue;
      const vote = standingVote(rememberedVoteOf(stored), this.now());
      if (!vote) gone.push(key);
      else if (JSON.stringify(vote) !== JSON.stringify(stored)) set[key] = vote;
    }
    if (Object.keys(set).length > 0) await this.area.set(set);
    if (gone.length > 0) await this.area.remove(gone);
  }

  async votedAt(key: string): Promise<RememberedVote | undefined> {
    await this.cleaned;
    const k = `${ELECTION_VOTE_PREFIX}${key}`;
    const stored = (await this.area.get(k))[k];
    const vote = standingVote(rememberedVoteOf(stored), this.now());
    if (!vote && stored !== undefined) await this.area.remove([k]).catch(() => undefined);
    if (vote && JSON.stringify(vote) !== JSON.stringify(stored)) await this.area.set({ [k]: vote }).catch(() => undefined);
    return vote;
  }

  async rememberVote(key: string, vote: RememberedVote): Promise<void> {
    await this.cleaned;
    const kept = rememberedVoteOf(vote);
    if (kept) await this.area.set({ [`${ELECTION_VOTE_PREFIX}${key}`]: kept });
  }

  async forgetVote(key: string): Promise<void> {
    await this.cleaned;
    await this.area.remove([`${ELECTION_VOTE_PREFIX}${key}`]);
  }
}
