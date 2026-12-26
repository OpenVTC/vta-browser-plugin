// Which VTA signing door may sign which document type.
//
// A copy of the VTA's one signing classification (verifiable-trust-
// infrastructure `vta-service/src/operations/signing_classification.rs`,
// VTI-KEY-089, `vault/sign-trust-task/0.4` item 7a), for the documents this
// wallet asks the member's agent to sign as a held identity. The VTA reads it
// at every door — `vault/sign-trust-task` (every version),
// `keys/sign-document` and `keys/derive-and-sign-document` — and refuses what
// it does not allow; the wallet reads the same table so it sends each document
// to the door that will sign it, and never sends an approval to a door that
// must refuse it:
//
// - **free**: any door.
// - **userVerified** (`auth/step-up/approve-response`,
//   `task-consent/decision`): only `vault/sign-trust-task`, and an approving
//   one only on 0.4 with item 7a user verification — the principal's own
//   approval of exactly that envelope. A declining one needs none; 0.1 / 0.2
//   still sign it when the version is signed for `assertionMethod`, and 0.4
//   signs every version of it.
// - **memberOnly / walletSignIn** (`auth/oob/grant`, `auth/oob/identify`,
//   `auth/signing-key/authorize`): only `vault/sign-trust-task`, under the VTA's
//   wallet sign-in gate (`vault/sign-oob.ts` builds those requests).
// - **memberOnly / ownDevice**: no VTA door at all. The member signs it with a
//   key on their own device (a step-up approver's `did:key`, a Management
//   Client, a second administrator).
//
// Matched by **slug**, in every version, under any authority and with or
// without a fragment, as the VTA matches. A Type URI is read in every SPEC §6.1
// form — the registry's, a path-form prefix (`https://x.example/tt/spec/…`, a
// DID URL `did:example:a/spec/…`) and the URN form
// (`urn:x:y:spec:task-consent:decision:0.2`) — with the same grammar as the
// VTA's parser (trust-tasks-rs `TypeUri`, mirrored by `@openvtc/trust-tasks`'
// `tryParseTypeUri`): lowercase slug segments, no leading-zero version, never
// `http`. A gated slug outside the registry's own request spelling has no gate
// that could hold it, so it is refused too; so is a `type` that names the
// registry and does not parse. A slug the table does not name is free here;
// the VTA also refuses a registry slug it does not pin, which this wallet
// cannot know. A document that is not a Trust Task (a credential, a directory
// card) is outside the classification.

import { REGISTRY_TYPE_URI_AUTHORITY, tryParseTypeUri } from "@openvtc/trust-tasks/runtime";

import { proofPurposeForDocumentType } from "./purpose.js";

/** Which door may sign a document type (the VTA's `SigningClass`). */
export type SigningClass =
  | { kind: "free" }
  | { kind: "userVerified"; declining: string }
  | { kind: "memberOnly"; gate: "walletSignIn" | "ownDevice"; declining?: string };

/** The VTA's gated rows: every slug its classification does not sign freely.
 *  Mirrors `signing_classification::REGISTRY`; keep the two in step. */
export const GATED_SIGNING_SLUGS: Readonly<Record<string, SigningClass>> = {
  "auth/step-up/approve-response": { kind: "userVerified", declining: "denied" },
  "task-consent/decision": { kind: "userVerified", declining: "deny" },
  "auth/oob/grant": { kind: "memberOnly", gate: "walletSignIn", declining: "decline" },
  "auth/oob/identify": { kind: "memberOnly", gate: "walletSignIn" },
  "auth/signing-key/authorize": { kind: "memberOnly", gate: "walletSignIn" },
  "auth/step-up/approver/attest": { kind: "memberOnly", gate: "ownDevice" },
  "consent/decision": { kind: "memberOnly", gate: "ownDevice" },
  "confirm/response": { kind: "memberOnly", gate: "ownDevice" },
  "git-ns/right/ratify": { kind: "memberOnly", gate: "ownDevice" },
  "hcp/entries/confirm": { kind: "memberOnly", gate: "ownDevice" },
  "hcp/grants/elect": { kind: "memberOnly", gate: "ownDevice" },
};

const REGISTRY_AUTHORITY = "https://trusttasks.org/";

interface ParsedType {
  slug: string;
  /** Exactly the registry's own spelling of a request (bare or `#request`):
   *  the VTA's `exactly_on_registry` and not a `#response`. */
  registryRequest: boolean;
}

/** `type` read as the VTA's `TypeUri` reads it, or `null` when it is not one. */
function parseType(type: string): ParsedType | null {
  const uri = tryParseTypeUri(type);
  if (!uri) return null;
  return {
    slug: uri.slug,
    registryRequest: uri.form === "path" && uri.authority === REGISTRY_TYPE_URI_AUTHORITY && uri.variant !== "response",
  };
}

/** Whether `type` names the registry, in any case. */
function namesRegistry(type: string): boolean {
  return type.slice(0, REGISTRY_AUTHORITY.length).toLowerCase() === REGISTRY_AUTHORITY;
}

/** The class of a document of `type` — `free` when the table does not name
 *  its slug, or when it is not a Trust Task Type URI at all. */
export function signingClassOf(type: unknown): SigningClass {
  if (typeof type !== "string") return { kind: "free" };
  const parsed = parseType(type);
  if (!parsed) return { kind: "free" };
  return GATED_SIGNING_SLUGS[parsed.slug] ?? { kind: "free" };
}

/** Stable code: the document is an approval the member's agent signs only on
 *  the principal's user verification (`vault/sign-trust-task/0.4` item 7a). */
export const SIGN_USER_VERIFICATION_REQUIRED = "sign/user-verification-required";
/** Stable code: the member signs this type with a key on their own device;
 *  no VTA door signs it. */
export const SIGN_OWN_DEVICE = "sign/own-device";
/** Stable code: the type is gated and this is not the registry's own request
 *  spelling of it, or it names the registry and does not parse; no door
 *  signs it. */
export const SIGN_NOT_SIGNABLE = "sign/not-signable";

/** A document the wallet will not send to the door it was about to use. */
export class SigningDoorError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = "SigningDoorError";
    this.code = code;
  }
}

/** Where `vault/sign-trust-task` signs `envelope`, read from its `type` and,
 *  for an approval, its `payload.decision`. */
export type VaultSigningDoor =
  /** 0.2: the ordinary checks (the wallet sign-in gate included). */
  | { door: "0.2" }
  /** 0.4: an approval. `userVerification` says whether item 7a needs the
   *  principal's user verification of exactly this envelope. */
  | { door: "0.4"; userVerification: boolean }
  /** No vault door signs it. */
  | { door: "refused"; code: string; reason: string };

function decisionOf(envelope: Record<string, unknown>): unknown {
  const payload = envelope.payload;
  return payload && typeof payload === "object" && !Array.isArray(payload)
    ? (payload as Record<string, unknown>).decision
    : undefined;
}

/**
 * The `vault/sign-trust-task` door for `envelope`. Mirrors the VTA's
 * `vault_gate` and the handler's item 7a rule:
 *
 * - an approving `approve-response` / `task-consent/decision`, in any version,
 *   goes to 0.4 with user verification;
 * - a declining one stays on 0.2 when its version is signed for
 *   `assertionMethod` (0.1 / 0.2 still sign that), and otherwise goes to 0.4
 *   without user verification (0.1 / 0.2 refuse an `authentication` version
 *   even declining);
 * - a type the member signs on their own device, a gated slug that is not the
 *   registry's own request spelling, and a `type` naming the registry that does
 *   not parse are refused.
 */
export function vaultSigningDoor(envelope: unknown): VaultSigningDoor {
  if (!envelope || typeof envelope !== "object" || Array.isArray(envelope)) return { door: "0.2" };
  const doc = envelope as Record<string, unknown>;
  const type = doc.type;
  if (typeof type !== "string") return { door: "0.2" };
  const parsed = parseType(type);
  if (!parsed) {
    return namesRegistry(type)
      ? { door: "refused", code: SIGN_NOT_SIGNABLE, reason: `${type} is not a type the agent classifies for signing` }
      : { door: "0.2" };
  }
  const cls = GATED_SIGNING_SLUGS[parsed.slug];
  if (!cls || cls.kind === "free") return { door: "0.2" };
  if (cls.kind === "memberOnly" && cls.gate === "ownDevice") {
    return {
      door: "refused",
      code: SIGN_OWN_DEVICE,
      reason: `${parsed.slug} is signed by the member with a key on their own device; the agent does not sign it`,
    };
  }
  if (!parsed.registryRequest) {
    return {
      door: "refused",
      code: SIGN_NOT_SIGNABLE,
      reason: `${type} is not a registry request of ${parsed.slug}, which is signed only under a gate that reads the registry's own type`,
    };
  }
  if (cls.kind === "memberOnly") return { door: "0.2" };
  if (decisionOf(doc) !== cls.declining) return { door: "0.4", userVerification: true };
  return proofPurposeForDocumentType(type) === "assertionMethod"
    ? { door: "0.2" }
    : { door: "0.4", userVerification: false };
}

/**
 * Why `keys/sign-document` or `keys/derive-and-sign-document` must not be asked
 * to sign `document`, or `null`. Mirrors the VTA's `general_signer_refusal`:
 * every gated slug, under any authority, and a `type` naming the registry that
 * does not parse. A document whose `type` is not a string (a credential's
 * array, a card's `@type`) is not a Trust Task and is not refused here.
 */
export function generalSignerRefusal(document: unknown): SigningDoorError | null {
  if (!document || typeof document !== "object" || Array.isArray(document)) return null;
  const type = (document as Record<string, unknown>).type;
  if (typeof type !== "string") return null;
  const parsed = parseType(type);
  if (!parsed) {
    return namesRegistry(type)
      ? new SigningDoorError(SIGN_NOT_SIGNABLE, `${type} is not a type the agent classifies for signing`)
      : null;
  }
  const cls = GATED_SIGNING_SLUGS[parsed.slug];
  if (!cls || cls.kind === "free") return null;
  if (cls.kind === "userVerified") {
    return new SigningDoorError(
      SIGN_USER_VERIFICATION_REQUIRED,
      `${parsed.slug} is signed only through vault/sign-trust-task, on the principal's user verification (VTI-KEY-089)`,
    );
  }
  if (cls.gate === "walletSignIn") {
    return new SigningDoorError(
      SIGN_NOT_SIGNABLE,
      `${parsed.slug} is signed only through vault/sign-trust-task, with the member's approval`,
    );
  }
  return new SigningDoorError(SIGN_OWN_DEVICE, `${parsed.slug} is signed by the member with their own device's key`);
}
