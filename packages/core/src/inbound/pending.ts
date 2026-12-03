// Durable store for inbound messages that have been delivered but not yet
// finished with (R1.6).
//
// The mediator deletes its queued copy the moment we ack, and the transport
// acks as soon as the `onInbound` handler's promise settles. So between "the
// message arrived" and "we durably wrote it down" the mediator's copy is the
// ONLY copy — and in MV3, teardown in that window is normal operation, not a
// crash. A `task-consent/request` lost there is unrecoverable: the challenge
// and payloadDigest it was signed over are gone, the VTA waits for a decision
// that can never arrive, and nothing reports a failure.
//
// So: write the whole message here BEFORE the handler resolves, and delete it
// only once the interaction has actually concluded. Anything still present at
// startup is work that was interrupted — see `listPendingInbound`, which the
// offscreen document drains on boot.
//
// This is deliberately separate from `dedup.ts`. That answers "have I already
// PROMPTED for this?" and is what stops a mediator replay raising a second
// popup. This answers "is this still OUTSTANDING?". A message can be both —
// prompted, then interrupted before the user decided — and in that case it
// must be re-driven rather than skipped, which is why the drain path bypasses
// the dedup check.

import type { KVStore } from "../store/kv-store.js";

// ## One key per record
//
// The records used to live in one array under one key, written by
// read-modify-write. IndexedDB runs each `get` and `put` in its own transaction
// and inbound frames are handled concurrently (one socket per agent, plus the
// approver's, and the transport does not await its frame handler), so two
// writes could interleave: `remove(A)` reads [A], `put(B)` reads [A] and writes
// [A, B], `remove(A)` writes [] — and B, already acked to the mediator, was
// gone. That is the R1.6 loss this store exists to prevent.
//
// Now every record is its own key, so each put and remove is one write and
// nothing a concurrent writer does can undo it. The key carries the agent, the
// transport-proved sender and the message id, so a message from one sender can
// never overwrite another's under a reused id.
//
// ## Bounded per sender
//
// Anyone who can authcrypt to the holder can send to it. The bound used to be
// one FIFO of 64 across everyone, so a burst from any sender evicted a verified
// consent request. Now each sender holds at most `MAX_PER_SENDER`, and past the
// global bound the sender holding the most loses its oldest — a flood evicts
// the flooder's own records, not the one consent request its agent sent.

const PREFIX = "inbound:pending/v2:";

/** Per-sender bound: one sender's backlog. */
const MAX_PER_SENDER = 16;

/** Global bound across all senders. */
const MAX_PENDING = 256;

function recordKey(r: { vtaDid: string; senderDid: string; id: string }): string {
  return `${PREFIX}${r.vtaDid}|${r.senderDid}|${r.id}`;
}

function senderPrefix(r: { vtaDid: string; senderDid: string }): string {
  return `${PREFIX}${r.vtaDid}|${r.senderDid}|`;
}

async function readAll(store: KVStore, keys: string[]): Promise<PendingInbound[]> {
  const out: PendingInbound[] = [];
  for (const k of keys) {
    const v = await store.get<PendingInbound>(k);
    if (v) out.push(v);
  }
  return out.sort((a, b) => a.receivedAt - b.receivedAt);
}

export interface PendingInbound {
  /** DIDComm message id. With `vtaDid` and `senderDid`, the record's key. */
  id: string;
  /** The full message, so the interaction can be re-driven from scratch. */
  message: Record<string, unknown>;
  /** Who the transport authenticated as the sender (the authcrypt `skid`'s
   *  DID, or the proven TSP VID). Stored beside the message because a
   *  re-driven message has no transport left to ask, and the message's own
   *  `from` is sender-written. */
  senderDid: string;
  /** Which VTA's session this arrived on: a decision is signed to that VTA,
   *  and the drain must not attribute a message to the wrong one. */
  vtaDid: string;
  /** True if it arrived on the approver's biometric-gated inbox, which
   *  changes both the signing identity and the popup's demands. */
  isApprover: boolean;
  /** ms since epoch, for age-based triage on drain. */
  receivedAt: number;
}

/**
 * Durably record an inbound message as outstanding.
 *
 * Call this — and await it — BEFORE the `onInbound` handler resolves, so the
 * ack (and with it the mediator's deletion of its copy) cannot land first.
 *
 * Idempotent per (agent, sender, id): an at-least-once redelivery refreshes the
 * record rather than duplicating it, and never resets `receivedAt`, so a
 * message that keeps being redelivered still ages honestly.
 */
export async function putPendingInbound(
  store: KVStore,
  entry: Omit<PendingInbound, "receivedAt"> & { receivedAt?: number },
): Promise<void> {
  const key = recordKey(entry);
  const existing = await store.get<PendingInbound>(key);
  const record: PendingInbound = {
    id: entry.id,
    message: entry.message,
    senderDid: entry.senderDid,
    vtaDid: entry.vtaDid,
    isApprover: entry.isApprover,
    receivedAt: existing?.receivedAt ?? entry.receivedAt ?? Date.now(),
  };
  await store.put(key, record);
  if (!existing) await enforceBounds(store, record);
}

/** Evict past the per-sender and global bounds, never the record just written. */
async function enforceBounds(store: KVStore, written: PendingInbound): Promise<void> {
  const keep = recordKey(written);
  const own = await store.keys(senderPrefix(written));
  if (own.length > MAX_PER_SENDER) {
    const records = (await readAll(store, own)).filter((r) => recordKey(r) !== keep);
    for (const r of records.slice(0, own.length - MAX_PER_SENDER)) {
      await store.delete(recordKey(r));
    }
  }
  const all = await store.keys(PREFIX);
  if (all.length <= MAX_PENDING) return;
  const records = (await readAll(store, all)).filter((r) => recordKey(r) !== keep);
  let excess = all.length - MAX_PENDING;
  while (excess > 0 && records.length > 0) {
    // The sender holding the most loses its oldest.
    const counts = new Map<string, number>();
    for (const r of records) counts.set(senderPrefix(r), (counts.get(senderPrefix(r)) ?? 0) + 1);
    const [heaviest] = [...counts.entries()].sort((a, b) => b[1] - a[1])[0]!;
    const victim = records.findIndex((r) => senderPrefix(r) === heaviest);
    const [r] = records.splice(victim, 1);
    await store.delete(recordKey(r!));
    excess--;
  }
}

/** Every message still outstanding, oldest first. Drain this at startup. */
export async function listPendingInbound(store: KVStore): Promise<PendingInbound[]> {
  return readAll(store, await store.keys(PREFIX));
}

/**
 * Drop a record once its interaction has genuinely concluded — a decision was
 * sent, or the message was refused/ignored on inspection.
 *
 * Do NOT call this merely because a prompt was raised. The window this store
 * exists to cover is precisely the one where a prompt is open and the worker
 * dies before the user answers.
 */
export async function removePendingInbound(
  store: KVStore,
  ref: { vtaDid: string; senderDid: string; id: string },
): Promise<void> {
  await store.delete(recordKey(ref));
}
