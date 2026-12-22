// Whether an identity separates its keys by role — key assurance level 2 or 3.
//
// At level 2 or 3 a DID document lists only its `attestation` keys under
// `assertionMethod`, and those sign only attestation artefacts, never a Trust
// Task document (VTI-KEY-081, VTI-VTA-009). Such an identity can therefore
// sign none of the approval versions signed for `assertionMethod`
// (`auth/oob/grant` 0.1–0.4, `auth/step-up/approve-response` 0.1–0.7,
// `task-consent/decision` 0.1–0.2): it approves only through the versions
// signed for `authentication` with its `operational` key (`auth/oob/grant/0.5`,
// `auth/step-up/approve-response/0.8`, `task-consent/decision/0.3` —
// VTI-KEY-089, dtgwg-trust-tasks-tf #1652).
//
// The signal is the one every receiver of an approval reads
// (`vta_sdk::key_assurance::approver::require_approver_method`): a document
// that binds `keyRoles` other than `authenticator`, or declares
// `keyAssurance.level` above 1, separates its keys by role. A persona DID's
// `keyRoles` binds `authenticator` alone (VTI-KEY-191) and separates nothing
// else. A document that does neither is level 1.
//
// A `keyRoles` or `keyAssurance` that cannot be read is judged as separating
// keys by role, never as level 1 because a member is malformed (VTI-KEY-101):
// the wallet then approves with the version every level can sign, rather than
// one the identity may hold no key for.

/** Whether the identity whose current, verified DID document is `doc`
 *  separates its keys by role (key assurance level 2 or 3). */
export function separatesKeysByRole(doc: unknown): boolean {
  if (!doc || typeof doc !== "object") return false;
  const d = doc as { keyRoles?: unknown; keyAssurance?: unknown };
  if (d.keyRoles !== undefined) {
    if (!d.keyRoles || typeof d.keyRoles !== "object" || Array.isArray(d.keyRoles)) return true;
    if (Object.keys(d.keyRoles).some((role) => role !== "authenticator")) return true;
  }
  if (d.keyAssurance !== undefined) {
    const ka = d.keyAssurance as { level?: unknown } | null;
    if (!ka || typeof ka !== "object" || Array.isArray(ka)) return true;
    const level = ka.level;
    if (typeof level !== "number" || !Number.isInteger(level) || level < 1 || level > 3) return true;
    if (level > 1) return true;
  }
  return false;
}
