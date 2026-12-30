/// <reference types="chrome" />

// The votes this wallet remembers casting, in `chrome.storage.local`.
//
// Only what the wallet's windows show is kept: the day and the outcome. Checking
// a vote needs neither: the member's agent keeps the receipts.

/** `chrome.storage.local` key prefix for a vote this wallet cast. Only the
 *  wallet's own windows are told of it; the page never is. */
export const ELECTION_VOTE_PREFIX = "election-vote:";

/** A vote this wallet cast: the day, and how the ballot box answered. Never a
 *  choice. */
export interface RememberedVote {
  /** The day in the browser's own time zone, `YYYY-MM-DD`. */
  on: string;
  /** The ballot box's outcome: `replaced` when it replaced an earlier vote. */
  status: string;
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
  const v = stored as { on?: unknown; at?: unknown; status?: unknown } | null | undefined;
  if (typeof v?.status !== "string") return undefined;
  const on = typeof v.on === "string" ? v.on : typeof v.at === "number" ? dayOf(v.at) : "";
  return DAY.test(on) ? { on, status: v.status } : undefined;
}

type VoteStorage = Pick<chrome.storage.StorageArea, "get" | "set" | "remove">;

/** The remembered votes in `area`. Made once, when the worker starts: records
 *  of another form are brought to this one then, and no vote is read or written
 *  before that is over. */
export class RememberedVotes {
  /** Settles once every record has this form. Never rejects: a read gives out
   *  this form whatever is stored, and the next start tries again. */
  readonly cleaned: Promise<void>;

  constructor(private readonly area: VoteStorage) {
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
      const vote = rememberedVoteOf(stored);
      if (!vote) gone.push(key);
      else if (JSON.stringify(vote) !== JSON.stringify(stored)) set[key] = vote;
    }
    if (Object.keys(set).length > 0) await this.area.set(set);
    if (gone.length > 0) await this.area.remove(gone);
  }

  async votedAt(key: string): Promise<RememberedVote | undefined> {
    await this.cleaned;
    const k = `${ELECTION_VOTE_PREFIX}${key}`;
    return rememberedVoteOf((await this.area.get(k))[k]);
  }

  async rememberVote(key: string, vote: RememberedVote): Promise<void> {
    await this.cleaned;
    const kept = rememberedVoteOf(vote);
    if (kept) await this.area.set({ [`${ELECTION_VOTE_PREFIX}${key}`]: kept });
  }
}
