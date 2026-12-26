<!-- Split out of CLAUDE.md; indexed there. Binding for any change in this area. -->

# Every outbound Trust-Task document is signed (SPEC §7.2 item 7a)

The VTA enforces the four checks a Trust Task specification declares for
itself, on the dispatch spine common to all three transports. Three of them
this wallet has always satisfied — `recipient`, `issuedAt`, audience binding.
The fourth it did not: **93 of the 141 task types it speaks declare `proof`
REQUIRED**, and nothing on the channel path attached one, so every `vault/*`,
`acl/*`, `vta/webvh/*`, `credential-exchange/*` and `vtc/*` call was refused
with `proofRequired` before reaching a handler.

**The channel signs, not the caller.** `signOutboundTask`
(`vta/trust-task.ts`) is called by `RestChannel.post`, `TspChannel.packForVta`
and `DidcommVtaTransport.packEnvelope` — the one place each transport funnels
through on the way out. The ~116 sites that call `buildTrustTask` know nothing
about it, which is the point: signing at each of them is the same decision
taken 116 times, and forgetting once is a task that breaks the day someone
turns a check on.

**A `SigningIdentity` is a REQUIRED channel input.** Not optional, not
defaulted — a channel that could be built without one is a channel that
silently sends unsigned documents. `loadHolder` already returns `signing`
beside `identity`, so the composition roots have it.

**What breaks it:** making the input optional; signing at a call site instead
(the next transport added would not inherit it); or reading the
specification's `isProofRequired` to decide — we sign unconditionally, because
a proof where one is merely RECOMMENDED is legal and strictly more
attributable, and a 141-entry table of which tasks need one goes stale
invisibly.

**The purpose is chosen by type, in the same place.** `signOutboundTask`
passes `proofPurposeForDocumentType(envelope.type)` (`trust-tasks/purpose.ts`)
to the signer: `authentication` for an operational document, `assertionMethod`
for the attestation types in `ATTESTATION_SLUGS` — by version
(`ASSERTION_METHOD_VERSIONS`: grant 0.1–0.4, approve-response 0.1–0.7,
decision 0.1–0.2, confirm/response 0.1); the later approval versions (grant
0.5, approve-response 0.8, decision 0.3), which an identity at key assurance
level 2 or 3 signs with its operational key, are `authentication`. That is the VTA's own rule,
and the VTA, the VTC and the did-hosting RP check it on what they receive (VTI
#1740, affinidi-webvh-service #213). Do not add a second table: a channel, a
signer and the page-facing `signTrustTask` all read the one rule.

**RP sign-in over DIDComm is `loginViaTrustTask` over a
`DidcommVtaTransport`** (`loginViaDidcomm`). Keep it that way rather than
growing a second login. The bare `auth/authenticate/0.1` it used to send for a
caller with no `signing` is gone, and `signing` is required: no RP serves that
form (did-hosting-control refuses it by name).

**Each DIDComm and TSP document is sent by its signer.** The VTA, the VTC and
the RPs act on a document from those transports only when its proof verifies
as its `issuer` and that issuer is the transport sender (VTI #1739,
affinidi-webvh-service #213). `signOutboundTask` takes the channel's sender DID
(`DidcommVtaTransport` and `TspChannel` pass the holder's) and refuses a signer
that is not it; REST passes none, because the consumer binds the issuer to the
bearer. Before signing it also names the signer as `issuer` when none is set,
fills a missing `id` or `issuedAt`, and refuses a document with no
`recipient`. Two consequences:

- The same-browser approver relay authcrypts its `task-consent/decision` **as
  the approver** (`buildTaskConsentDecision`'s `sender`); the worker's session
  only carries the forward.
- A per-site persona cannot sign in over DIDComm or TSP: its keys, keyAgreement
  included, live at the VTA. `doDidcommLogin` refuses one up front
  (`didcomm-login.ts`), and persona sign-in is the REST path.

**What the executors push and reply is verified under `authentication`.**
`verifyTrustTaskProof` with `expectedProofPurpose` also requires the
verification method to be listed under that relationship in the signer's DID
document, because the resolver finds a key under any of them. Replies
(`verifyTrustTaskReply`), `task-consent/request`, step-up `approve-request` and
`task-consent/decision#response` all require `authentication`, which is what
the VTA, the VTC and the did-hosting RP sign them for. The one opt-out is the
Mediator Lens (`replyProofPurpose: "any"`): a mediator is none of those, and
signs its `messaging/*` replies for a purpose of its own.

**A proof may be a proof set, and a `pq` signer's post-quantum proof is
required.** `proof` is one object or an array (VTI-KEY-103). A VTA whose DID
lists an ML-DSA `authentication` key signs every reply with an
`eddsa-jcs-2022` proof and an `mldsa{44,65,87}-jcs-2024` one (VTI #3508).
`verifyTrustTaskProof` verifies **every** member, each over its own
configuration without `proofValue` plus the document without `proof`. It
requires one signer and one `proofPurpose` across the set, and refuses an empty
array, a method named twice, or an unknown suite rather than skipping it. The
hash and the `proofValue` base are fixed by the suite, as `vta-signing`'s
`di.rs` fixes them: SHA-256/`z`, SHA-256/`u`, SHA-384/`u` and SHA-512/`z` for
eddsa, 44, 65 and 87. As VTI's `verify_core` does, a signer whose effective
posture is `pq` (`did/posture.ts`, a port of
`affinidi-did-common`'s `crypto_posture`) must carry a proof under every
algorithm it publishes for that relationship (VTI-KEY-222). A `classical` or
`hybrid` signer is held to the proofs it sent, so its single Ed25519 proof
verifies. The VTC, the did-hosting server, a ballot box and a mediator sign
that way. **What breaks it:** reading `proof` as one object anywhere a reply's
proof is inspected (`assertSignedByCommunity` walks `result.proofs`). Also:
accepting a set when only some members verify, requiring ML-DSA of a signer
whose effective posture is not `pq` (that refuses every hybrid service), or reading the
posture from one controller's document when the set was resolved through
several.

**Signing in enrolls the RP for its own step-ups, and nothing else.** An RP
session step-up's approve-request must be signed by an enrolled executor; the
set for that one flow is the enrolled set plus the RP DID the page's origin is
pinned to by an approved sign-in, when it is the `rpDid` the step-up names
(`rpStepUpExecutorDids`, fed `signedInRpDid` by the background after
`pageStepUpBindingRefusal` passes). The human confirmed that RP at the login
prompt, and the approve-response only elevates that RP's own session, so
making them also list it under "Enrolled executor DIDs" protected nothing.
**What breaks it:** letting the page supply `signedInRpDid`, or widening
executor-initiated pushes (task consent, disclosure step-up) with sign-in
pins — those arrive from no origin and keep the enrolled set alone.

**An RP step-up is answered by the identity that signed in.** The control
plane addresses the approve-request to the session's subject and accepts an
answer only from it. A site signed in to as a per-site persona has the persona
as its subject, so `handleApproveSessionStepUp` decides the identity the way
sign-in does (`stepUpIdentity` → `decideSiteIdentity`, never the picker) and
the offscreen signs the approve-response as that persona through the VTA
(`personaTaskSigner` → `signAsEntry`: an approving one at
`vault/sign-trust-task/0.4` on the person's user verification, see
`step-up-and-pasted-links.md`). **What breaks it:** signing every step-up with
the holder key (a persona session's step-up is then refused "addressed to …,
not this wallet"), or letting the page name the entry.

**What is deliberately NOT signed by a channel:** `provision/integration`,
which signs its own document with an `authentication`-purpose proof in
`provision/request.ts` and sends outside the channels. Routing it through one
would overwrite or duplicate that proof.

**The REST bearer is two signed Trust Tasks, not a bespoke route.**
`getVtaBearer` (`vta/auth.ts`) posts `auth/challenge/0.1` (with
`payload.subject`, which the VTA's handler requires) and then
`auth/authenticate/0.2` to `/trust-tasks` with no bearer; the VTA dispatches
that family by `type` ahead of the session check, and the authenticate proof
*is* the sign-in. It signs through `signOutboundTask` like every channel and
verifies the VTA's signed, threaded replies with `decodeTrustTaskHttpReply`
(`vta/http-reply.ts`, split out so `auth.ts` need not import the channel that
imports it). This replaced `POST /auth/challenge` + an authcrypted
`POST /auth/`, which vti #1858 deleted: a wallet still on them got a 405 from
every VTA on that release, and REST, the fallback when a mediator stops
answering, could not sign in at all.

`tests/vta.outbound-signing.mjs` pins it, running the real verifier over the
document as the counterparty receives it — a signature copied from another
document satisfies an "is there a `proof` member" check and fails this one.
