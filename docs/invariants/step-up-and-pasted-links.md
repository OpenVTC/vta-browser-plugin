<!-- Split out of CLAUDE.md; indexed there. Binding for any change in this area. -->

# Step-up approvers: one key per community, sealed, never named by a page

`window.vtaWallet.{approverIdentity, approveStepUp, attestApprover,
approveDecision}` serve a VTC's `approverSigned` step-up
(`auth/step-up/approver/attest/0.1`, carried in
`auth/step-up/approve-response/0.7`) and its `approverSigned` decision evidence
(carried in `task-consent/decision/0.2`). The store is
`core/src/store/step-up-approver.ts`; the checks and the statement are
`core/src/trust-tasks/approver-attest.ts`; the page rules are
`extension/src/approver-policy.ts`.

**One approver per audience, minted and sealed rather than derived.** Each VTC
gets a fresh CSPRNG Ed25519 `did:key`, so no two communities can correlate the
user by it. Its seed is sealed (X25519 → HKDF → AES-GCM, audience and DID bound
into info and AAD) to a wallet sealing key whose secret half is wrapped under
the approver KEK (`ApproverPrfSecretWrap`). That is what lets
`approverIdentity` mint a new community's DID with **no gesture** while the
seed is never at rest unsealed; every *use* needs the biometric that unwraps the
sealing secret. HKDF from one root was rejected: the DID could not be named
without the gesture, unwrapping the root would yield every community's key, and
forgetting a community would not forget its key. The sealing key itself is
created by the first gesture available — an enrolment, or the one-off setup
prompt `approverIdentity` raises in a wallet that has none.

**Every passkey ceremony is in one key domain, with its own PRF salt**
(`prfDomainSalt`, `PrfDomain`): `holder` (the stored root salt), `vtaApprover`,
`stepUpApprover`, `signInUv`. The wallet unlock evaluates `holder` and
`vtaApprover` in one gesture; the step-up approver prompt evaluates
`stepUpApprover` only; sign-in approval `signInUv` only. Before this every
ceremony evaluated the one salt, so the routine unlock's output opened every
community's approver key. The challenge carries the decision, but the PRF
output does not depend on it and the assertion is not verified: the gesture is
a presence check in its domain, not a cryptographic binding to the change.
**What breaks it:** running a ceremony in a domain other than the key it wraps
or opens (`tests/prf-domains.test.mts`), or describing the gesture as bound to
the payload. The VTA DTTE
approver (`approver-identity.ts`, one per VTA) is a separate key and store and
is untouched.

**Every call is held to the origin's pinned RP** (`pageApproverAudienceRefusal`):
an `audience` other than the pinned `rpDid` is refused, or a page could read
every community's approver DID. **The approver key is chosen by the wallet from
the audience**; no parameter names one. `approveStepUp` refuses before any
prompt unless that approver is in `request.approvers` and `request.boundTo`
equals the VTC digest recomputed from the `operation` the prompt then shows
(`vtcStepUpBoundTo`, pinned to `vti_common`'s vectors); the offscreen document
re-runs the same checks beside the key. The reason is the page's text and is
labelled unverified; the operation is the checked part.

**A payment provider's one-time code is never stored for a prompt or shown.** An
operation may carry one (`payments/community/cards/authorize`, the governor's own
step-up). The digest is checked and signed over the true payload, in memory; what
goes into `chrome.storage.session` for the approver window
(`approverConsentRecord`) and for a page's `signTrustTask` prompt
(`renderSignDocument`) names `code` and `state` and hides their values
(`withoutCode`). No line logs a request.

**The approve-response is the one approval a page may have signed**, and only
the one carrying, unchanged, a statement `approveStepUp` issued to that origin
within five minutes, for the same RP, subject and challenge, signed `asDid` the
subject — once (`approverResponseRefusal`, consumed before signing). It takes
no second approval prompt (signed as an identity the agent holds, it takes the
person's user verification: see the last section); every other `auth/step-up/approve-*` stays refused by
`pageSignRefusal`. The holder signs a page's document for the purpose its type
decides (`proofPurposeForDocumentType`, mirroring the VTA's
`ATTESTATION_SLUGS`): an approve-response is `assertionMethod`.

**A decision statement (`purpose: decision`) comes only from
`approveDecision`.** A VTC (#1920) accepts `approverSigned` evidence on a
`task-consent/decision/0.2`: an attest/0.1 statement whose `subject` is the
administrator who signs the decision, `audience`/`recipient` the VTC,
`challenge` the decision's `challenge` and `boundTo` its `payloadDigest`. The
console calls

```ts
const { statement, approverDid } = await window.vtaWallet.approveDecision({
  audience: vtcDid,                   // must be the origin's pinned RP
  subject: adminDid,                  // the decision's signer (asDid below)
  action: { type: a.typeUri, payload: a.payload, actionId: a.actionId, summary: a.summary },
  decision: { challenge: a.challenge, payloadDigest, decision: "approve" | "deny", reason? },
});
// then, unchanged:
await window.vtaWallet.signTrustTask({ asDid: adminDid, envelope: {
  type: "https://trusttasks.org/spec/task-consent/decision/0.2", recipient: vtcDid,
  payload: { challenge, payloadDigest, decision, reason?, actionId?,
             evidence: { kind: "approverSigned", statement } } } });
```

`payloadDigest` is the task-consent **wire** digest
(`vti_common::task_consent::wire_digest`: domain `vta/task-consent/v1\0`, *not*
the step-up tag, salted with the challenge the VTC issued *this* administrator
for the action — the listing's own `payloadDigest` is an unsalted display
digest and is not it). The wallet recomputes it from `action.{type,payload}`
(`taskConsentWireDigest`, pinned to `vti_common`'s vectors) in the background
and again in the offscreen beside the key, and refuses on a mismatch
(`step-up-approver/bound-to-mismatch`) before any prompt. It never mints for a
decision: no approver for the audience is `step-up-approver/not-enrolled`. The
prompt shows the action (type, payload, action id), APPROVE or DENY, the
console's note (`reason`), and the VTC's summary labelled unverified; the
gesture's binding includes approve/deny. `attestApprover` refuses `decision`
and `stepUp` (`attestApproverPurposeRefusal`), in the background and the
offscreen.

The decision around the statement is the second exemption from a second
prompt, shaped exactly like the approve-response one: `signTrustTask` routes
any `decision/0.2` whose evidence claims `approverSigned` to
`decisionResponseRefusal`, never to the generic prompt. It is signed once,
spent before signing, when it carries the statement `approveDecision` issued to
this origin within five minutes, unchanged, addressed to the same RP, with the
same challenge, `payloadDigest`, decision, `reason` and `actionId`, no other
member, signed `asDid` the statement's subject. Otherwise it is refused. A
statement issued for a step-up cannot ride a decision, nor the reverse
(`IssuedApproverStatement.purpose`).

**What breaks it:** storing a prompt's request without `approverConsentRecord`;
letting a page pass an approver DID or key; deriving the
per-audience keys from one root; skipping the `boundTo` recompute or doing it
only in the background; recomputing a decision's digest under the step-up tag,
or unsalted; accepting an `audience` other than the pin; storing a
sealing key without the approver wrap (`unwrapSecret` accepts passthrough
silently — `loadStepUpApprover` refuses it); letting `attestApprover` sign a
`decision`; or widening either exemption past "the statement just issued, with
what the human saw". `core/tests/store.step-up-approver.mjs`
and `extension/tests/approver-policy.test.mts` pin these.

# A step-up link: the community's request, the person's answer (VTI-LNK-125 – 131)

Someone acting for the person with a key they delegated — their assistant over
`vtc-mcp`, say — can redeem a VTC step-up but never make one. The community
refuses it with a single-use handle beside the inline request, and the
assistant shows the person a `step-up` link. The person pastes it into the
popup (`OpenPastedLink`, `RUNTIME_PASTED_LINK`, extension pages only) or
clicks it on a page (`handleTriggerLink` routes `step-up` away from the
sign-in window). `background.ts::runStepUpLink` drives it:

1. `OFFSCREEN_STEP_UP_FLOW` `read` (`step-up-flows.ts`): only a community the
   wallet holds a `didSelfIssued` identity at (`isEntryFor`), or nothing is
   sent (`not-in-records`). Where it holds more than one, the read sends
   nothing and answers `choose`; the background asks the person which
   (`requestStepUpIdentityChoice`, `kind=step-up-identity`,
   `step-up-identity-choice.tsx`, the labels the wallet's own records hold)
   and reads again with that `entryId`, held to the identities offered
   (VTI-LNK-129). Then its DID document resolved and verified;
   `auth/step-up/requests/show/0.2` **issued by that identity and signed by
   the agent as it** (`signTaskAsEntry`, `authentication`, checked unchanged
   by `assertSignedAsSent`), with the handle
   (`core/vtc/step-up-handoff.ts`). Only a refusal of that version or type
   (`unsupportedVersion`, `unsupportedType`, `isUnservedShowRefusal`) sends
   the same read again as `requests/show/0.1`, as the same identity; the
   returned request must be the approve-request version the show version
   returns (0.7 for show 0.2, 0.5 for 0.1). Never a key made for the read: the
   community answers a handle only to a reading signed by its step-up's
   subject, and refuses any other as an unknown handle without spending it
   (VTI-LNK-126), so a fresh key would never be answered — and one that
   *was* answered would be a community letting anyone who saw the link take
   the step-up. The returned `request` must be an approve-request the
   community signed, to its subject, unexpired, and bound to the returned
   operation (`binding-mismatch`); the subject must be the identity the read
   was signed as (`not-the-subject`). `notFound` is `step-up-gone` (outcome
   `expired`), and the read is **never retried as another identity**
   (VTI-LNK-129).
2. The same `check-step-up`, approver prompt (`via: { kind: "link" }`: the
   identity from the wallet's own record, the reason labelled as signed by the
   community) and `sign-step-up` as `approveStepUp`. There is no page and no
   origin pin: the audience is the community the read came from.
3. `answer`: the approve-response at the version the show version fixes —
   0.8 (`authentication`) for show 0.2, 0.7 (`assertionMethod`) for 0.1 —
   signed by the agent as the subject (`signTaskAsEntry`, purpose from
   `proofPurposeForDocumentType`), posted to the community. Never back to
   whoever made the link.

The outcome is a notification, since the popup closes when the prompt opens.

**What breaks it:** showing anything from the link or the link's producer as
what is being approved; reading a step-up for a community not in the records;
signing the read with anything but the identity the records hold there
(`newApproverKey`, a holder key, a session key); picking among several
identities for the person, or trying the next after a refusal;
skipping the binding recompute; falling back to show 0.1 on
`requests/show:notFound` (the handle's refusal is final), or reading at a
show version outside `READING`; answering through anything but the
community's own endpoint; or letting a page send `RUNTIME_PASTED_LINK`.
`core/tests/vtc.step-up-handoff.mjs` and `extension/tests/step-up-flows.test.mts`
pin these.

# A pasted sign-in code: the assistant's key, the person's number (VTI-LNK-105 – 107)

An assistant over `vtc-mcp` signs its own key in as the person with
`vtc_sign_in`: it opens an `auth/oob` request and hands the person a
`sign-in` link. It has no page on the community's portal, so the link can
never be clicked there, and a click anywhere else is `wrong-origin`. The
popup's paste box (`OpenPastedLink`, `RUNTIME_PASTED_LINK`) therefore takes a
`sign-in` link as well as a `step-up` one, and `openPastedSignIn` opens the
sign-in window with a flow record carrying **`pasted: true` and no origin**.

VTI-LNK-105 binds a reader that *recorded* an activation origin; a paste has
none, which is the footing of a code scanned with a camera. What stands in for
the page is what the spec gives a scan:

- **Nothing is skipped.** The confirm screen is shown even for one identity,
  with a note that the code was pasted (`pasted` on the `confirm` result):
  there was no click on the portal to take as the go-ahead (VTI-LNK-106).
- **The person types the number.** The flow never waits for, or takes, a
  page's number (`pageNumber` drops it; `handleTriggerLinkNumber` skips a
  pasted record), so the number the assistant shows is entered by hand and
  checked by the community (VTI-LNK-107).
- **Only a community already in the records.** A pasted code for a site the
  wallet does not know is `not-member`: joining and adopting a DID host start
  on the site's own page, where the origin can be checked.
- **No origin is pinned** for a pasted sign-in (`pinSignInOrigin`).

**What breaks it:** inferring "pasted" from a missing `origin` (a click whose
origin went missing must stay `wrong-origin` — `pasted` is an explicit flag
set only by the popup path); letting a pasted flow auto-continue or read a
page number; offering a join from a pasted code; or letting a page send
`RUNTIME_PASTED_LINK`. `extension/tests/sign-in-flows.test.mts` and
`sign-in-view.render.test.mts` pin these.

**An issued approver statement is spent once, and claimed synchronously.**
`handleSignApproverDecision` / `handleSignApproverResponse` take
`claimStatement(key)` before their first `await`: reading the issued record and
removing it are separate storage calls, and two requests carrying one statement
could otherwise both pass. A step-up statement records the request's
`sessionId`, and the approve-response must echo exactly it.

# A console's key authorization is approved like a sign-in

A community console that wants a key it holds to act as the member (its own
console key at enrolment, or "authorize another key") asks the wallet to sign an
`auth/signing-key/authorize` document `asDid` the member's identity. Once
enrolled, that key signs as the member at that community until it lapses, so
the member's agent signs one only with this device's UV decision over the
unsigned document's digest (`ext["org.openvtc.uv-consent"]`), and each `id`
once — the same gate as a sign-in grant (the VTA's `oob_sign_in::authorize`).
Without that decision the agent refuses it.

`handleSignTrustTask` therefore routes an `asDid` signature of any
`auth/signing-key/authorize` type (`isKeyAuthorizationType`: the slug, at any
host and version) away from the plain signing prompt, **after** the same
refusals and origin-pin check every page signature gets, to the sign-in window
(`?kind=key-authorization`). `key-authorization-flows.ts` runs in the offscreen
document: `prepare` holds the document to `keyAuthorizationRefusal` (the
authorize type, issuer = `asDid` = `identityDid`, an Ed25519 `did:key` that is
not the identity, unsigned, addressed) and shows `key-review` — the key's last
eight characters as the person's phone shows them, the device label, the end;
`grant-digest` binds the passkey ceremony to the digest of exactly the document
sent (`issuer` set to `asDid`); `respond` signs through
`vaultSignKeyAuthorization` with the passkey, PIN or phone approval, built by
`uvConsentFor` as for a grant. A decline sends nothing. The background keeps
the page's document and the signed answer: the window never supplies the
document and never sees the signature, which goes back only to the page that
asked. Closing the window is a denial.

**What breaks it:** signing an authorization on the generic prompt (the agent
refuses it, and a wallet that worked around that would be signing the member's
authority on a click); letting the window supply or change the document;
computing the digest over anything but the document sent; or returning the
signed authorization to the window. `extension/tests/key-authorization-flows.test.mts`,
`sign-in-view.render.test.mts` and `core/tests/vault.sign-oob.mjs` pin these.

# A payment approval device: the community's approver, for the member's own payments

`window.vtaWallet.payments.enrolApprover({ hostDid, member?, label? })`
(`payments-page.ts`, `payments-page-offscreen.ts`; the draft
`payments/community/approvers/enrol/{start,finish}/0.1`, pinned from VTI's
`payments` branch by `scripts/pin-payments-drafts.sh`) makes this wallet's
approver for a community one of the member's **payment approval devices**
there. The community then offers it on the member's own card payments from its
portal, and the existing `approveStepUp` and `step-up` link paths answer them
unchanged. It never answers an administrative act at the community.

- **The gates are the portal channels'**: the page is `hostDid`'s
  `SignInPortal` by its verified DID document, the wallet may reach the
  endpoint, and the member is one of the wallet's own identities there
  (`member` only picks among them).
- **The person decides first**, on the approver prompt (`kind: "paymentEnrol"`)
  with the approver's gesture, **before anything is signed**: the gesture
  unseals the approver and does not depend on the challenge the community
  issues next. A closed window or no PRF output signs nothing and sends
  nothing.
- **Then, in order**: `enrol/start` signed as the member (never a portal sign-in
  key: the device is what guards a payment against that key); the approver's
  `enrol` statement over that challenge, bound to the enrolment id
  (`sign-enrol`, the same as `attestApprover`'s); `enrol/finish` signed as the
  member carrying it unchanged. `start`'s `audience` must be `hostDid`, and
  `finish`'s answer must name the device enrolled.
- **The key is the wallet's, by the audience**, never named by the page. When
  the wallet had one already, the device shown is the device enrolled, or
  nothing is sent.
- **A later device waits for one the member has** (`enrol/finish` rule 7):
  the community holds the `finish` and refuses it `permissionDenied` with a
  `stepUpHandoff` for the member's existing devices only. The wallet answers
  the page `{ held: { enrollmentId, stepUpHandoff, heldUntil } }`
  (`paymentApproverHeldOf`; a page error carries no data, so this is a result),
  and keeps what it sent (`HeldEnrolment`, `chrome.storage.session`,
  `payments-held:<enrollmentId>`, trusted contexts only). The page shows the
  `step-up` link; the other device answers it on the ordinary `step-up` link
  path. Then the page calls again with `resume: enrollmentId`, and the wallet
  sends the **identical** `finish` — after gates 1–3, for the same page origin,
  community and member, before `heldUntil` (15 minutes, the community's hold)
  and at most `MAX_RESENDS` times (each held resend writes a notice to the
  member's devices). A resume prompts for nothing and the approver signs
  nothing: the person decided at the first call, and a device cannot approve
  its own enrolment. Never resend on a timer — a resend before the approval
  only mints another pending step-up. Any refusal, or the binding, forgets it.
- **The approver cannot read its notices unattended.** `approvers/notices` is
  signed by the approver's own key, and every use of that key takes the
  gesture, so the wallet does not poll it in the background.

The community allows one rebinding of such a key: enrolled again as the same
member's step-up approver (an invite, say, once they are an administrator). It
is never bound to another identity, and a removed one is never bound again —
`approverAlreadyBound` then, which the page hears by that code.

**What breaks it:** signing `start` before the person decides; letting a page
name the approver or the member beyond picking among the wallet's identities;
signing either document with anything but the member's own identity;
treating a payment device as an answer to anything but the member's own
payment; or letting a resume send anything but the stored `finish` for its own
page and member. `extension/tests/payments-page.test.mts` pins these.

# An approval signed as a held identity needs the person's user verification (VTI-KEY-089)

The member's agent signs an approving `auth/step-up/approve-response` or
`task-consent/decision` as an identity it holds **only** through
`vault/sign-trust-task/0.4`, on item 7a's user verification: a
`task-consent/decision/0.3` to the agent, `approve`, with `challenge` =
`payloadDigest` = the digest of exactly the envelope (`userVerificationDigest`),
signed by this browser's UV key (unsealed by the passkey's PRF output, the
`signInUv` domain) or by this device with a PIN's proof. It refuses such an
approval at `vault/sign-trust-task` 0.1 / 0.2 in every version and at
`keys/sign-document` / `keys/derive-and-sign-document` always, and refuses a
type the member signs on their own device (`auth/step-up/approver/attest`,
`consent/decision`, `confirm/response`, `git-ns/right/ratify`,
`hcp/entries/confirm`, `hcp/grants/elect`) at every door. That is the agent's
one signing classification; `@openvtc/pnm-core`'s
`trust-tasks/signing-class.ts` is this wallet's copy of it, and every door
helper reads it before sending: `vaultSignTrustTask` (0.2) refuses an approval
or an own-device type with a `SigningDoorError` (`sign/user-verification-required`,
`sign/own-device`), `vaultSignWithUserVerification` refuses an approving one
with no verification, and `keysDeriveAndSignDocument` / `agentSignCard` refuse
every gated type.

**Every signature as a vault entry goes through `signAsEntry`** (offscreen):
the page's `signTrustTask` with `asDid` (an approve-response carrying an
approver statement, a decision carrying approver evidence), a persona's
step-up answer (`personaTaskSigner`), a step-up link's answer and a join
request (`signTaskAsEntry`). It reads the door from the classification
(`vaultSigningDoor`): 0.2 for everything it signs there, a declining approval of
a version signed for `assertionMethod` included; 0.4 without verification for a
declining `approve-response/0.8` or `decision/0.3`; and for an approving one, the
sign-in window (`?kind=approval-uv`, `approval-uv-flows.ts`), opened by the
background at the offscreen document's request (`RUNTIME_APPROVAL_UV_OPEN`,
offscreen only). The window shows what is approved, as whom and for whom, binds
the passkey ceremony to the envelope's digest, and hands the PRF output or a PIN
of six or more to the flow, which signs at 0.4 and checks the answer is exactly
the envelope sent. A remote approval (item 7a form 2) is not served by the agent
yet: the chooser does not offer the phone, and a browser whose only way of
approving is the phone is refused at `prepare`, with words naming what to do
(“Sign-in approval” → “Switch to PIN” in the options page). A decline, a cancel
or a closed window signs nothing. The flow holds a copy of the envelope, and a
deadline — its `expiresAt`, never more than five minutes — after which the
window cancels and closes itself, the flow rejects its caller, and a
confirmation is refused; an approval already lapsed is never shown. The agent
session the signature goes through is fetched after the person confirms, not
before the wait.

A Type URI is read with `@openvtc/trust-tasks`' `tryParseTypeUri`, the mirror
of the agent's own parser, so every SPEC §6.1 form (a path prefix, a DID URL,
the URN form) is classified by its slug as the agent classifies it.
`pageSignRefusal` likewise refuses an approval, a decision or a sign-in in any
letter case of the registry's authority, under another authority or as a URN,
before the generic prompt.

So a persona-held identity's approval now takes **a second gesture**: the
approval prompt (the step-up consent, the approver prompt) decides *what*, and
this one proves *who*, in its own key domain. The holder-signed path (no
`asDid`, or `asDid` the holder) is unchanged: the wallet signs with its own key
and no agent door is involved.

**What breaks it:** sending an approving approve-response or decision to
`vaultSignTrustTask`, `vaultTaskSigner` or a `keys/sign-*` door; signing as an
entry anywhere but through `signAsEntry`; letting the window supply or change the
envelope, or see its signature; computing the digest over anything but the
envelope sent; or offering a remote approval on this path before the agent
serves form 2. `core/tests/vault.signing-door.mjs` and
`extension/tests/approval-uv-flows.test.mts` pin these; the last also checks
that `signAsEntry` is the only place the offscreen document signs as an entry.
