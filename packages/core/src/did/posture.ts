// An identity's cryptographic posture (`vta/dids/_shared/0.5` §21): what its
// DID document declares in `cryptoPosture` (`classical`, `hybrid` or `pq`),
// capped at what the document publishes.
//
// A port of `affinidi-did-common` 0.6.9 `posture::crypto_posture` (its
// `effective` reading), the one implementation VTI's verifiers read through
// (`TrustTaskVmResolver::declares_pq`). §21.1 item 4 asks every party to read
// one document the same way, so this follows the Rust rule by rule:
//
// - no declaration, `classical`, or a value that is none of the three: classical;
// - `hybrid` or `pq` falls to classical when the suite is not whole: no
//   `keyRoles`; no ML-DSA-65 key under `authentication`; an `assertionMethod`
//   key but no ML-DSA one there; a DIDComm service but no ML-KEM-1024 key under
//   `keyAgreement`; a TSP service but no `MLKEM768-X25519` key there; a DIDComm
//   service whose `accept` lacks `didcomm/v2;env=pq-hybrid`; or a TSP
//   encryption key that cannot be chosen (named but not a TSP key under
//   `keyAgreement`, or unnamed beside both an X25519 and an `MLKEM768-X25519`);
// - a whole `pq` whose DIDComm service also accepts another profile is `hybrid`.
//
// Like the Rust reading it looks at multicodecs and lengths only, and a method
// it cannot decode is passed over (as `filter_map` does there).

import { multibase } from "@openvtc/vti-didcomm-js";
import { base64urlToBytes } from "../util/base64url.js";

export type CryptoPosture = "classical" | "hybrid" | "pq";

/** The top-level member a document declares its posture in (§21.1). */
export const CRYPTO_POSTURE_MEMBER = "cryptoPosture";
export const PQ_HYBRID_ACCEPT = "didcomm/v2;env=pq-hybrid";

// affinidi-encoding 0.2.5 multicodecs, and the posture module's lengths.
const X25519_PUB = 0xec;
const ML_DSA_44_PUB = 0x1210;
const ML_DSA_65_PUB = 0x1211;
const ML_DSA_87_PUB = 0x1212;
const ML_KEM_1024_PUB = 0x120d;
/** Provisional private-use code TSP Rev 3 uses (`posture::MLKEM768_X25519_PUB`). */
const MLKEM768_X25519_PUB = 0x300000;
const AKP_CODEC: Readonly<Record<string, number>> = {
  "ML-DSA-44": ML_DSA_44_PUB,
  "ML-DSA-65": ML_DSA_65_PUB,
  "ML-DSA-87": ML_DSA_87_PUB,
};

interface ListedKey {
  id: string;
  codec: number;
  len: number;
}

const isMlDsa = (k: ListedKey) =>
  (k.codec === ML_DSA_44_PUB && k.len === 1312) ||
  (k.codec === ML_DSA_65_PUB && k.len === 1952) ||
  (k.codec === ML_DSA_87_PUB && k.len === 2592);
const isTspHybrid = (k: ListedKey) => k.codec === MLKEM768_X25519_PUB && k.len === 1216;
const isX25519 = (k: ListedKey) => k.codec === X25519_PUB && k.len === 32;

/**
 * The effective posture of the identity whose current DID document is `doc`:
 * the declared one, capped at what the document publishes (§21.1 items 2, 3).
 */
export function effectiveCryptoPosture(doc: unknown): CryptoPosture {
  if (!doc || typeof doc !== "object" || Array.isArray(doc)) return "classical";
  const d = doc as Record<string, unknown>;
  const declared = d[CRYPTO_POSTURE_MEMBER];
  if (declared !== "hybrid" && declared !== "pq") return "classical";

  const id = typeof d.id === "string" ? d.id : "";
  const ka = keys(d, id, "keyAgreement");
  const auth = keys(d, id, "authentication");
  const assertion = keys(d, id, "assertionMethod");
  const didcomm = servicesOf(d, "DIDCommMessaging");
  const tsp = servicesOf(d, "TSPTransport");

  let whole = "keyRoles" in d;
  if (!auth.some((k) => k.codec === ML_DSA_65_PUB && k.len === 1952)) whole = false;
  if (assertion.length > 0 && !assertion.some(isMlDsa)) whole = false;
  if (didcomm.length > 0 && !ka.some((k) => k.codec === ML_KEM_1024_PUB && k.len === 1568)) whole = false;
  if (tsp.length > 0 && !ka.some(isTspHybrid)) whole = false;
  if (didcomm.some((s) => !acceptEntries(s).includes(PQ_HYBRID_ACCEPT))) whole = false;
  if (tsp.length > 0 && !tspKeyChosen(id, tsp, ka)) whole = false;
  if (!whole) return "classical";
  if (declared === "pq" && didcomm.some((s) => acceptEntries(s).some((e) => e !== PQ_HYBRID_ACCEPT))) {
    return "hybrid";
  }
  return declared;
}

/** What `doc` lists under `relationship`. */
export function listedEntries(doc: Record<string, unknown>, relationship: string): unknown[] {
  const entries = doc[relationship];
  return Array.isArray(entries) ? entries : [];
}

/** Most entries of one relationship of a DID document, as in Rust (`affinidi-did-common`): one listed twice counts twice. */
const MAX_LISTED_KEYS = 64;
/** Most of them that may be long, as post-quantum keys are. */
const MAX_LONG_KEYS = 8;
/** A multikey of more characters is long. An Ed25519 or P-256 key has about 50. */
const LONG_KEY_CHARS = 200;

/** Which limit the keys `doc` lists under `relationship` are over, if any. Decodes none of them. */
export function tooManyKeys(doc: Record<string, unknown>, relationship: string): string | undefined {
  if (listedEntries(doc, relationship).length > MAX_LISTED_KEYS) {
    return `lists more than ${MAX_LISTED_KEYS} ${relationship} keys`;
  }
  const did = typeof doc.id === "string" ? doc.id : "";
  return tooManyLongKeys(listedMethods(doc, did, relationship), relationship);
}

/** {@link tooManyKeys} for methods that were already looked up. */
export function tooManyLongKeys(methods: readonly unknown[], relationship: string): string | undefined {
  const long = methods.filter((m) => {
    const multikey = (m as { publicKeyMultibase?: unknown } | null | undefined)?.publicKeyMultibase;
    return typeof multikey === "string" && multikey.length > LONG_KEY_CHARS;
  });
  if (long.length <= MAX_LONG_KEYS) return undefined;
  return `lists more than ${MAX_LONG_KEYS} ${relationship} keys of over ${LONG_KEY_CHARS} characters`;
}

/** The methods listed under `relationship`, by reference or embedded; `undefined` for a reference to none. */
function listedMethods(doc: Record<string, unknown>, did: string, relationship: string): unknown[] {
  const methods = Array.isArray(doc.verificationMethod) ? (doc.verificationMethod as unknown[]) : [];
  return listedEntries(doc, relationship).map((entry) => {
    if (typeof entry !== "string") return entry;
    // `DocumentExt::get_verification_method`: the id as written, or a
    // fragment against the document's id.
    const wanted = entry.startsWith("#") ? `${did}${entry}` : entry;
    return methods.find((m) => {
      const mid = (m as { id?: unknown })?.id;
      return typeof mid === "string" && (mid === entry || mid === wanted || (mid.startsWith("#") && `${did}${mid}` === wanted));
    });
  });
}

/** The methods listed under `relationship` that decode. */
function keys(doc: Record<string, unknown>, did: string, relationship: string): ListedKey[] {
  const out: ListedKey[] = [];
  for (const vm of listedMethods(doc, did, relationship)) {
    const decoded = decodePublicKey(vm);
    if (decoded) out.push({ ...decoded, id: decoded.id.startsWith("#") ? `${did}${decoded.id}` : decoded.id });
  }
  return out;
}

/** `VerificationMethod::decode_public_key`: `publicKeyMultibase` first, then a
 *  JWK (OKP Ed25519 / X25519, EC, AKP ML-DSA). `undefined` when neither decodes. */
function decodePublicKey(vm: unknown): ListedKey | undefined {
  if (!vm || typeof vm !== "object") return undefined;
  const m = vm as { id?: unknown; publicKeyMultibase?: unknown; publicKeyJwk?: unknown };
  const id = typeof m.id === "string" ? m.id : "";
  try {
    if (typeof m.publicKeyMultibase === "string") return { id, ...decodeMultikey(m.publicKeyMultibase) };
    const jwk = m.publicKeyJwk as Record<string, unknown> | undefined;
    if (!jwk || typeof jwk !== "object") return undefined;
    if (jwk.kty === "OKP" && (jwk.crv === "Ed25519" || jwk.crv === "X25519") && typeof jwk.x === "string") {
      return { id, codec: jwk.crv === "X25519" ? X25519_PUB : 0xed, len: base64urlToBytes(jwk.x).length };
    }
    if (jwk.kty === "AKP" && typeof jwk.alg === "string" && jwk.alg in AKP_CODEC && typeof jwk.pub === "string" && jwk.priv === undefined) {
      return { id, codec: AKP_CODEC[jwk.alg] as number, len: base64urlToBytes(jwk.pub).length };
    }
    // An EC key is neither ML-DSA, ML-KEM nor X25519: no posture rule reads it.
    return undefined;
  } catch {
    return undefined;
  }
}

/**
 * The longest multikey read, as in `@openvtc/vti-didcomm-js`. Rust
 * (`affinidi-encoding`) reads 8,192. The posture is the same either way: an
 * ML-DSA-87 key, the longest in use, has 3,544 characters, and a longer text
 * is no key that a rule asks for.
 */
export const MAX_MULTIKEY_LEN = 4096;

/**
 * `affinidi-encoding` 0.2.5 `decode_multikey_with_codec`: base58btc (`z`) for
 * every codec, or base64url (`u`) for a codec whose canonical prefix is `u` —
 * the ML-DSA keys (`canonical_multikey_prefix`). `@openvtc/vti-didcomm-js`'s
 * `decodeMultikey` reads `z` only, so the `u` form is read here, for the
 * posture alone: a `u`-encoded ML-DSA key still cannot sign a proof this
 * wallet verifies until that library reads it too.
 */
function decodeMultikey(value: string): { codec: number; len: number } {
  if (value.length > MAX_MULTIKEY_LEN) throw new Error("multikey too long");
  if (value.startsWith("u")) {
    const raw = base64urlToBytes(value.slice(1));
    let n = 0;
    while (n < raw.length && (raw[n]! & 0x80) !== 0) n++;
    const codec = varint(raw.slice(0, n + 1));
    if (codec !== ML_DSA_44_PUB && codec !== ML_DSA_65_PUB && codec !== ML_DSA_87_PUB) {
      throw new Error("a base64url multikey of a codec whose canonical prefix is z");
    }
    return { codec, len: raw.length - (n + 1) };
  }
  const { codec, key } = multibase.decodeMultikey(value);
  return { codec: varint(codec), len: key.length };
}

function varint(bytes: Uint8Array): number {
  let value = 0;
  let shift = 0;
  for (const b of bytes) {
    value += (b & 0x7f) * 2 ** shift;
    shift += 7;
  }
  return value;
}

function servicesOf(doc: Record<string, unknown>, type: string): Record<string, unknown>[] {
  const services = Array.isArray(doc.service) ? (doc.service as unknown[]) : [];
  return services.filter((s): s is Record<string, unknown> => {
    if (!s || typeof s !== "object") return false;
    const t = (s as { type?: unknown }).type;
    return t === type || (Array.isArray(t) && t.includes(type));
  });
}

/** Every `accept` entry: on the service (DIDComm v2.0, did:peer) and on its
 *  endpoint object or objects (v2.1). */
function acceptEntries(s: Record<string, unknown>): string[] {
  const strings = (v: unknown) => (Array.isArray(v) ? v.filter((e): e is string => typeof e === "string") : []);
  const out = strings(s.accept);
  const ep = s.serviceEndpoint;
  if (Array.isArray(ep)) {
    for (const item of ep) if (item && typeof item === "object") out.push(...strings((item as { accept?: unknown }).accept));
  } else if (ep && typeof ep === "object") {
    out.push(...strings((ep as { accept?: unknown }).accept));
  }
  return out;
}

/** Whether the TSP encryption key can be chosen without guessing (§21.6 item 2). */
function tspKeyChosen(did: string, tsp: Record<string, unknown>[], ka: ListedKey[]): boolean {
  const named = tsp.map((s) => s.encryptionKey).find((v): v is string => typeof v === "string");
  if (named !== undefined) {
    const wanted = named.startsWith("#") ? `${did}${named}` : named;
    const found = ka.find((k) => k.id === wanted);
    return !!found && (isTspHybrid(found) || isX25519(found));
  }
  return !(ka.some(isTspHybrid) && ka.some(isX25519));
}
