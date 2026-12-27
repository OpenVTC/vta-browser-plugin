// Holding a community's answer about an election to what was asked, and to
// itself (VTI-VOT-012): it is of the election asked for, at the community asked,
// and the digest it states is that of the manifest it carries. Everything a
// ballot binds to names the election by that digest, so a digest the wallet has
// not worked out itself says nothing about the manifest shown beside it.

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

/** {@link requireElectionAsked}, and that the digest it states is its manifest's. */
export async function requireElectionShown(
  shown: { manifest: object; manifestDigest: string },
  asked: { community: string; electionId: string },
): Promise<void> {
  requireElectionAsked(shown, asked);
  if ((await wholeManifestDigestOf(shown.manifest)) !== shown.manifestDigest) {
    throw new ElectionInvalidError("its digest is not that of the manifest shown");
  }
}
