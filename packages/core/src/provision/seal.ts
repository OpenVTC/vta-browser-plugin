// Seal a calendar connector's CalDAV password to the VTA (VTI-CAL-106).
//
// The one bundle this wallet *produces*: `SealedPayloadV1::CalendarCredential`,
// sealed to a single-use wrapping key the VTA answered from
// `keys/import-wrapping-key/0.1`. Mirrors `seal_calendar_credential` and
// `seal_payload` in `vta-sdk/src/sealed_transfer/{calendar,mod}.rs`, and the
// armor encoder in `armor.rs`, byte for byte where the VTA checks:
//
//   CBOR(SealedPayloadV1) → fragments of ≤ 32 KiB → per chunk
//   CBOR(ChunkPlaintext) → HPKE base seal (AAD = chunk header) →
//   CBOR(HpkeSealed) → armor.
//
// Byte fields are encoded as CBOR arrays of integers, as ciborium writes and
// reads `[u8; N]` / `Vec<u8>` without `serde_bytes` (see `open.ts`); a CBOR
// byte string would not deserialise on the VTA.
//
// The password is never kept: it exists in this function's arguments and in the
// sealed output only. The producer assertion is `PinnedOnly` — the request that
// carries the bundle is authenticated and the wrapping key is single-use and
// seconds old, so that is the honest assertion (as the SDK's own sealer says).

import { ed25519 } from "@noble/curves/ed25519.js";
import { base58, base64 } from "@scure/base";
import { base58btcDecode } from "../trust-tasks/canonical.js";
import { sealBase } from "@openvtc/vti-tsp-js/hpke";
import { Encoder } from "cbor-x";

import { buildChunkAad } from "./armor.js";
import { crc24 } from "./crc24.js";

const HPKE_INFO = new TextEncoder().encode("vta-sealed-transfer/v1");
const CHUNK_VERSION = 1;
const DIGEST_ALGO = "sha256";
const MAX_PAYLOAD_FRAGMENT = 32 * 1024;
const LINE_WIDTH = 64;

// Plain maps with string keys; no cbor-x records/structures extension, which
// the VTA's ciborium decoder would not understand.
const cbor = new Encoder({ useRecords: false, mapsAsObjects: true, variableMapSize: true });

/** The X25519 public key behind an Ed25519 `did:key` (multicodec 0xed01). */
export function x25519FromEd25519DidKey(didKey: string): Uint8Array {
  const prefix = "did:key:z";
  if (!didKey.startsWith(prefix)) throw new Error("seal: the wrapping key is not a did:key");
  const raw = base58btcDecode(didKey.slice(prefix.length));
  if (raw.length !== 34 || raw[0] !== 0xed || raw[1] !== 0x01) {
    throw new Error("seal: the wrapping key is not an Ed25519 did:key");
  }
  return ed25519.utils.toMontgomery(raw.subarray(2));
}

/** Encode bytes the way ciborium writes `[u8; N]` / `Vec<u8>`: an array of integers. */
function byteArray(b: Uint8Array): number[] {
  return Array.from(b);
}

function hexLower(b: Uint8Array): string {
  return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}

function armorChunk(bundleId: Uint8Array, chunkIndex: number, totalChunks: number, sealed: Uint8Array): string {
  const lines = [
    "-----BEGIN VTA SEALED BUNDLE-----",
    "Version: 1",
    `Bundle-Id: ${hexLower(bundleId)}`,
    `Chunk: ${chunkIndex + 1}/${totalChunks}`,
    `Digest-Algo: ${DIGEST_ALGO}`,
    "",
  ];
  const b64 = base64.encode(sealed);
  for (let i = 0; i < b64.length; i += LINE_WIDTH) lines.push(b64.slice(i, i + LINE_WIDTH));
  const crc = crc24(sealed);
  lines.push("=" + base64.encode(new Uint8Array([(crc >> 16) & 0xff, (crc >> 8) & 0xff, crc & 0xff])));
  lines.push("-----END VTA SEALED BUNDLE-----");
  return lines.join("\n") + "\n";
}

/** Seal any `SealedPayloadV1` body (externally tagged, `tag` in snake_case) to an X25519 key. */
export async function sealPayloadV1(
  recipientX25519: Uint8Array,
  tag: string,
  body: Record<string, unknown>,
  rng: (n: number) => Uint8Array = (n) => crypto.getRandomValues(new Uint8Array(n)),
): Promise<string> {
  if (recipientX25519.length !== 32) throw new Error("seal: recipient key must be 32 bytes");
  const payloadBytes = cbor.encode({ [tag]: body }) as Uint8Array;
  const total = Math.max(1, Math.ceil(payloadBytes.length / MAX_PAYLOAD_FRAGMENT));
  if (total > 0xffff) throw new Error("seal: payload too large");
  const bundleId = rng(16);
  const producerDid = "did:key:z" + base58.encode(new Uint8Array([0xed, 0x01, ...ed25519.getPublicKey(rng(32))]));

  const out: string[] = [];
  for (let i = 0; i < total; i++) {
    const fragment = payloadBytes.subarray(i * MAX_PAYLOAD_FRAGMENT, Math.min((i + 1) * MAX_PAYLOAD_FRAGMENT, payloadBytes.length));
    const plaintext: Record<string, unknown> = {
      version: CHUNK_VERSION,
      bundle_id: byteArray(bundleId),
      chunk_index: i,
      total_chunks: total,
      ...(i === 0
        ? { producer_did: producerDid, producer_assertion: { producer_did: producerDid, proof: { type: "pinned_only" } } }
        : {}),
      payload_fragment: byteArray(fragment),
    };
    const aad = buildChunkAad({ version: CHUNK_VERSION, bundleId, chunkIndex: i, totalChunks: total, digestAlgo: DIGEST_ALGO });
    const { enc, ciphertext } = await sealBase(cbor.encode(plaintext) as Uint8Array, aad, recipientX25519, HPKE_INFO);
    const sealed = cbor.encode({ kem_encap: byteArray(enc), aead_ciphertext: byteArray(ciphertext) }) as Uint8Array;
    out.push(armorChunk(bundleId, i, total, sealed));
  }
  return out.join("\n");
}

/**
 * Seal a CalDAV app-specific password to the VTA's single-use wrapping key
 * (`wrappingKey` of a fresh `keys/import-wrapping-key/0.1` answer), naming the
 * server and account it is for — the VTA refuses a bundle whose `endpoint` or
 * `username` differs from the request's. Returns the armor that
 * `caldav.sealedPassword` / `caldavPassword` carries.
 */
export function sealCalendarCredential(
  wrappingKeyDid: string,
  endpoint: string,
  username: string,
  password: string,
): Promise<string> {
  return sealPayloadV1(x25519FromEd25519DidKey(wrappingKeyDid), "calendar_credential", { endpoint, username, password });
}

/**
 * Seal a calendar's private iCalendar address to the VTA's single-use wrapping
 * key, for an `icsBusy` connector (`ics.sealedAddress` on `create/0.2`,
 * `icsAddress` on `update/0.2`). The address is a credential — whoever holds it
 * reads the calendar — so it reaches the VTA only sealed (VTI-CAL-124). Mirrors
 * `seal_calendar_ics_address` in `vta-sdk/src/sealed_transfer/calendar.rs`.
 */
export function sealCalendarIcsAddress(wrappingKeyDid: string, address: string): Promise<string> {
  return sealPayloadV1(x25519FromEd25519DidKey(wrappingKeyDid), "calendar_ics_address", { address });
}
