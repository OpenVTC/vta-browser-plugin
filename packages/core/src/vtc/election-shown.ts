// Holding a community's answer about an election to what was asked, and to
// itself (VTI-VOT-012): it is of the election asked for, at the community asked,
// and the digest it states is that of the manifest it carries. Everything a
// ballot binds to names the election by that digest, so a digest the wallet has
// not worked out itself says nothing about the manifest shown beside it.

import { hasDidCharacters } from "./shown-text.js";
import { base58btcEncode, jcsCanonicalize, sha256 } from "../trust-tasks/canonical.js";

/** The community's answer about an election contradicts itself, or is not of
 *  the election asked for: nothing is done on it. */
export class ElectionInvalidError extends Error {
  readonly code = "electionInvalid" as const;
  constructor(readonly why: string) {
    super(`The community's answer about this election contradicts itself: ${why}. Nothing was done.`);
    this.name = "ElectionInvalidError";
  }
}

/** The digest of a manifest as it was received, whole: SHA-256 of its RFC 8785
 *  form, as a base58btc multibase multihash. The one an election's
 *  `manifestDigest` is. */
export async function wholeManifestDigestOf(manifest: object): Promise<string> {
  const hash = await sha256(jcsCanonicalize(manifest));
  const out = new Uint8Array(2 + hash.length);
  out.set([0x12, 0x20]);
  out.set(hash, 2);
  return `z${base58btcEncode(out)}`;
}

/** Throws {@link ElectionInvalidError} unless `shown`, a `vtc/elections/show`
 *  answer, is of the election asked for. */
export function requireElectionAsked(shown: { manifest: object }, asked: { community: string; electionId: string }): void {
  const manifest = (shown as { manifest?: { community?: unknown; electionId?: unknown } } | null)?.manifest;
  if (typeof manifest !== "object" || manifest === null) throw new ElectionInvalidError("it has no manifest");
  if (manifest.electionId !== asked.electionId) throw new ElectionInvalidError("it is about another election than the one asked for");
  if (manifest.community !== asked.community) throw new ElectionInvalidError("its manifest names another community");
}

/** {@link requireElectionAsked}, that the digest it states is its manifest's, and
 *  {@link requireDisclosureAgrees}. */
export async function requireElectionShown(
  shown: { manifest: object; manifestDigest: string; disclosure?: unknown },
  asked: { community: string; electionId: string },
): Promise<void> {
  requireElectionAsked(shown, asked);
  if ((await wholeManifestDigestOf(shown.manifest)) !== shown.manifestDigest) {
    throw new ElectionInvalidError("its digest is not that of the manifest shown");
  }
  requireDisclosureAgrees(shown);
}

type Json = Record<string, unknown>;

function sameValue(a: unknown, b: unknown): boolean {
  return a !== undefined && b !== undefined && jcsCanonicalize(a) === jcsCanonicalize(b);
}

/**
 * Throws {@link ElectionInvalidError} where the disclosure beside a manifest
 * (VTI-VOT-090) states another fact than the manifest does. The digest covers
 * only the manifest, so what the manifest states is read from there; this
 * refuses a community that says otherwise next to it. A member the disclosure
 * leaves out contradicts nothing.
 *
 * What no manifest states, and nobody but the community says: who operates the
 * ballot box (`ballotBoxOperator`, `sameOperator`), and what the roll's party is
 * called and is to the community (`rollCredential.memberOfName`,
 * `memberOfKind`), except whether it is the community itself.
 *
 * Also refuses a manifest naming a party by what cannot be a DID: a DID is shown
 * in the wallet's own sentences, as nothing else a community writes is.
 */
export function requireDisclosureAgrees(shown: { manifest: object; disclosure?: unknown }): void {
  const m = shown.manifest as { ballotBox?: unknown; revote?: unknown; trustees?: unknown; community?: unknown; board?: Json; roll?: Json };
  const d = shown.disclosure as Json | null | undefined;
  if (typeof d !== "object" || d === null || Array.isArray(d)) throw new ElectionInvalidError("it does not say how the election is run");
  const parties = [m.community, m.ballotBox, m.roll?.memberOf, m.board?.auditors, (m.trustees as Json | null | undefined)?.dids];
  if (!parties.flat().every((did) => did === undefined || hasDidCharacters(did))) {
    throw new ElectionInvalidError("its manifest names a party by something that is not a DID");
  }
  const stated: [string, unknown, string][] = [
    ["ballotBox", m.ballotBox, "which ballot box it uses"],
    ["revote", m.revote, "whether a vote can be changed"],
    ["boardVisibility", m.board?.visibility, "who reads its board"],
    ["auditors", m.board?.auditors, "who its auditors are"],
    ["trustees", m.trustees, "who its trustees are"],
  ];
  const against = (what: string) => new ElectionInvalidError(`the community and the election's manifest do not agree on ${what}`);
  for (const [member, fact, what] of stated) {
    if (d[member] !== undefined && !sameValue(d[member], fact)) throw against(what);
  }
  if (d.rollCredential !== undefined) {
    const said = d.rollCredential as Json | null;
    const party = m.roll?.rule === "credential" ? m.roll.memberOf : undefined;
    const itself = said?.memberOfKind === "thisCommunity";
    if (party === undefined || said?.memberOf !== party || (said.memberOfKind !== undefined && itself !== (party === m.community))) {
      throw against("whose membership credential counts");
    }
  }
}
