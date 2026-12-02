# CLAUDE.md — PNM Browser Plugin

The MV3 browser-extension wallet: holds the user's DIDs/credentials, runs the
mediator inbound sessions — one per onboarded agent (offscreen document), and renders consent/step-up
approvals for VTA-gated operations. Two facts dominate all design here:
**MV3 tears down workers at any moment as normal operation**, and **consent
prompts are security controls** — one silently lost prompt is a gated action
that never got its human check (guide rule R7.2).

## Cross-service networking & integration discipline

Read the ecosystem doc set in `../design-docs/` before changing VTA/mediator
interaction code:

- **`vti-stack-development-guide.md`** — binding rules (R-numbers below);
  paste its pre-merge checklist into PRs.
- **`vti-networking-remediation-plan.md`** — deliverable **D8** covers this
  repo (with vti-didcomm-js; `pnm-relay` was the third and no longer exists —
  see R4.1).
- **`vti-architectural-direction.md`** — design-level rationale.

Rules that bite hardest here:

- **Nothing is deployed — do not write compatibility folds.** The extension has
  never been published to the Chrome Web Store and has no users outside this
  workspace, so "an older agent is still a supported peer" is not true and the
  fold it justifies is dead code that reads like a live constraint. Dual-accept
  arms for the trust-tasks #279 re-casing and a legacy inbound-dedup record were
  both removed for exactly this reason; don't reintroduce the pattern. Match the
  spelling the registry declares **today**, with `===`. When a wire format
  changes, the plugin and the VTA cut over together — say so in the coordinating
  issue rather than absorbing the old shape here. This is also why a request to
  another repo should not ask for a deprecation window on this repo's behalf.

  **TSP is not an exception either.** The Trust Spanning Protocol is a ToIP
  specification with implementations nobody here controls, and
  `@openvtc/vti-tsp-js` once kept a frozen decode-only Rev 2 codec for exactly
  that reason. It was deleted when the specification released 1.0
  (`YTSP-BAA`, October 2026): the package now speaks 1.0 only and refuses every
  other MAJOR — Rev 2 and Rev 3 included — as `E_TSP_REVISION`, in step with
  affinidi-tsp 0.3 and the reference `tsp_sdk` 0.16. MAJOR is the
  specification's own "not interoperable" signal, so honouring it is the
  protocol, not a fold. Do not reintroduce a draft reader; a lagging TSP peer
  upgrades.

- **R3.7 — match errors on stable machine-readable codes, never on strings,
  and parse error *bodies* before throwing on status.** Any condition this
  wallet must detect needs a stable field agreed with the Rust side —
  coordinate contract changes, don't guess shapes (R3.6). A `Response` body
  reads **once**: if you have already parsed it, build the error with
  `errorFromBody(doc, status, statusText)`, never by handing the spent
  `Response` back to `errorFromResponse` — that throws into a swallowing
  `catch` and silently degrades to a status-only guess.
  The same rule faces the other way on the page bridge: every
  `window.vtaWallet.*` rejection carries a `code` beside its `message`
  (`src/page-error.ts`, `docs/page-bridge-errors.md`). A refusal a gate or the
  offscreen document raises names its code (`PageRefusal`, or the channel's
  refusal class); the offscreen document sends `pageFailure(e)` so the code is
  read while the error's class is still known. A new wallet code goes in
  `WALLET_ERROR_CODES` and the document's table together — a test compares them.
- **Endpoints this wallet did not choose are vetted before they are dialed, and
  production gets no opt-out.** A mediator's REST, auth and WebSocket URLs come
  out of its DID document; a VTA's REST base is written from one at onboarding.
  Each goes through `@openvtc/vti-didcomm-js` 0.8's `netPolicy`
  (`net-guard.js`): https/wss only, no credentials in the URL, no loopback,
  private, link-local, carrier-NAT or local-only host, and no redirect
  followed. `walletNetPolicy` (`extension/src/net-policy.ts`) is the single
  place that decides, and it keys off the build — `npm run dev` builds with
  `--mode development`, so `import.meta.env.DEV` is set and the policy carries
  `allowInsecure` **and** `allowPrivate`; every packaged build gets neither.
  **Since 0.8 those two flags are independent**: `allowInsecure` admits
  `http:`/`ws:` and nothing more, so a local mediator or VTA needs both, and a
  dev setup that sets only the first fails on `localhost` where it used to
  work. A refusal is `code: "E_BLOCKED_ENDPOINT"` — match it with
  `isBlockedEndpointError`, which is structural on the code because the library
  and this package's did:webvh guard are two classes carrying one code (R3.7).
  `transport-diagnosis.ts` renders it as `mediator/blocked-endpoint`, and the
  refusal is deliberately not classified from a probe: nothing was contacted.
  What none of this can do in a browser: an extension has no DNS API, so a
  public name that *resolves* to a private address still passes. `allowHosts`
  is the answer to that and needs a pinned list the wallet does not yet hold.
- **R1.6 + MV3 — persist before ack.** Anything that acknowledges a mediator
  message must durably store it first; assume the worker/offscreen document
  dies on the next line. **Satisfied — and easy to break again**: see "How
  persist-before-ack is held" below before touching the inbound path.
- **R1.5 — reconnect must re-arm on failure, with exponential backoff.** Cap
  the *delay*, never the attempt count, and re-arm on **every** failure
  including first-connect: an `onClose`-driven retry cannot cover a session
  that never opened, because no open means no close. Use
  `ReconnectScheduler` (`packages/core/src/inbound/reconnect.ts`) rather than
  a fresh `setTimeout` loop.
- **R1.2 — every outbound fetch gets a timeout.** Apply it at the point
  `fetch` is *injected* (`withFetchTimeout`), not at the call site. Every
  network helper here takes an optional `fetch` for testability, so a literal
  `grep "fetch("` finds almost nothing — the real calls are spelled `f(...)`,
  `fetchFn(...)`, `this.fetchImpl(...)`.
- **R4.1 — the shared core is extracted; keep it that way.** This rule used to
  read "shared code with pnm-relay and vti-didcomm-js is a liability until
  extracted: the relay never received this repo's body-first error-parsing
  fix". That is done and the note had gone stale: **`pnm-relay` no longer
  exists.** Its `rest-channel.ts` / `request-task.ts` were consolidated into
  `@openvtc/pnm-core` — the copy `pnm-extension` and `pnm-pwa` both consume,
  which carries the body-first parse (`decodeTrustTaskHttpAck` reads the body,
  then builds with `errorFromBody`; `errorFromResponse` appears nowhere) and the
  `ConsentRequired` union. Nothing depends on `@openvtc/pnm-relay`, and
  `rp-sdk-js` is a separate server-side SIOPv2 verifier, not its successor.
  (`vti-networking-remediation-plan.md` F5, resolved by consolidation.)

  What survives is the *rule*, not the defect: `vti-didcomm-js` is still a
  separate implementation of the same wire contract, so a transport or
  error-shape fix has to land in both. A third copy is what R4.1 exists to
  prevent — do not reintroduce one.

## How persist-before-ack is held (R1.6)

This was an open defect and is now closed, in two halves that only work
together. Both are load-bearing, and neither is obvious from the code that
depends on it.

**The transport acks after handoff.** `@openvtc/vti-didcomm-js` 0.6.2+
(`_dispatchFrame` in `mediator-transport.js`) awaits `_deliver` — which awaits
your `onMessage` — and only then acks. The ack is what tells the mediator to
delete its queued copy, so acking first would make the mediator's copy the only
copy during the window where we hold nothing. **The plugin's `^0.6.2` floor is
therefore a correctness constraint, not a version preference.** An older
transport acks first and silently reintroduces the defect.

**The handler persists before it returns.** `onInboundMessage` in
`src/offscreen.ts` awaits `putPendingInbound` (`core/src/inbound/pending.ts`)
as its first action, so the whole message is durably stored before the promise
settles and the ack goes out. `offscreen.ts` and `background.ts` drain
`listPendingInbound` on boot, so anything interrupted mid-decision is re-driven
rather than lost. `tests/inbound.ack-ordering.mjs` pins the ordering.

**What breaks it:** making `onInboundMessage` return before the write settles
(dropping the `await`, moving the persist after a branch, or handling a message
type on a path that skips it), or relaxing the `vti-didcomm-js` floor below
0.6.2. `pending.ts` is deliberately separate from `dedup.ts` — dedup answers
"have I already prompted for this?", pending answers "is this still
outstanding?" A message can be both, which is why the drain path bypasses the
dedup check.

**A second `vti-didcomm-js` floor, for an unrelated reason: `^0.10.0` is a
correctness constraint too.** Since the Rev 3 cutover the wallet reads
long-framed TSP replies — spec Rev 3 widened the `-E` count to cover the
ciphertext, so any TSP message past ~12 KB is framed with the six-byte long
count code and its qb64 text starts `--E`, not `-E`. Through 0.8.x the inbound
demux (`_onFrame` in `mediator-transport.js`) classified TSP by
`text.startsWith("-E")`, so a large reply was handed to the DIDComm unpacker,
thrown out as a poison frame, and — because the throw returns before the ack —
**never acked**, so the mediator redelivered it on every reconnect forever while
the waiter timed out. This is not hypothetical: a `keys/list` with no context
filter returns a full page of records, crosses the threshold, and was silently
lost (the VTA logged the reply sent; the wallet saw nothing). 0.10.0 moved the
test into `isTspFrameText`, which matches both `-E` and `--E`. Below it, every
TSP reply over ~12 KB vanishes. `tests/did.egress-socket.mjs`'s control was
rewritten for the same release's *other* change — 0.9+ runs the resolver's own
`net-guard` on `did:webvh` resolution by default, so a bare `vtiResolve(did, {})`
is refused before it dials; the control now relaxes the dependency's policy to
keep proving the fixture is reachable, and the production path (guard first, then
`vtiResolve(did, {})`) is unchanged.

## Inbound is attributed to the sender the transport proved, never to `from`

A DIDComm message's `from` is plaintext its sender writes. What the envelope
proves is the authcrypt sender key (`skid`), and `@openvtc/vti-didcomm-js`
0.12 hands that to us as a `VerifiedSender` — the third argument of the
`onInbound` handler (`connectMediatorSession` passes it through) — after
refusing any authcrypt message whose `from` is not the `skid`'s DID. On the TSP
path `unpackInboundTsp` proves the sender itself. `onInboundMessage` takes that
DID as `senderDid`, **persists it with the message** (`PendingInbound.senderDid`,
because a re-driven message has no transport left to ask), and every parser
that decides whether to believe an unsigned notice keys on it:
`parseTaskConsentOutcome` believes a reply only from the executor the decision
was sent to (`AwaitingDecision.executorDid`, else the session's VTA), drops an
unsigned success `#response`, and believes a proof only if it verifies as that
executor under `authentication` (an error document may be unsigned);
`parseTaskConsentGranted` only from this session's VTA.

The same holds for replies. `DidcommMessageBridge.sendAndAwaitReply` takes a
**required** `from` — the peer(s) whose reply it is — and
`MediatorSessionBridge` hands it to the session's `waitFor` filter, so a frame
on the thread from anyone else is never returned as the answer. A thread id is
a message id this wallet sent through the mediator, not a secret. Name the
addressee: the VTA (plus the forwarding mediator, whose refusal of the hop is
an answer) in `DidcommVtaTransport`, the mediator in `MediatorClient`, the RP in
`loginViaDidcomm`.

**The `^0.12.0` floor is a correctness constraint too**: below it `from` is
unbound and the verified sender is not delivered at all.

**What breaks it:** reading `message.from` to decide anything; dropping
`senderDid` from the pending record; or widening an outcome's accepted sender
to "any enrolled executor" — a party that never received the decision would
then be able to tell a human their approval failed, and make this wallet forget
the decision it is waiting on.

## Every outbound Trust-Task document is signed (SPEC §7.2 item 7a)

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
for the attestation types in `ATTESTATION_SLUGS`. That is the VTA's own rule,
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
(`personaTaskSigner`; `vault/sign-trust-task` signs this type for
`assertionMethod`). **What breaks it:** signing every step-up with the holder
key (a persona session's step-up is then refused "addressed to …, not this
wallet"), or letting the page name the entry.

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

## Setup asks two questions, and they are not the same question

**How far this wallet's authority reaches** and **which context it keeps its
own settings in** are separate, and collapsing them is the mistake the flow is
shaped to prevent. A management console needs authority over every context
*and* one ordinary context to store its state in; expressing "everywhere" by
leaving the context blank would leave it nowhere to put that.

So `onboard-view.tsx` asks both, always. The old flow asked neither properly:
it offered "let the agent choose" (omit `payload.context`, let the inference
rules run) and the reply does not have to name what they picked — so a wallet
could finish onboarding without knowing where its own configuration had landed.
`context` is now a **required** input to `runProvisionIntegration`, which also
makes `provision/integration:contextRequired` unreachable: inference never
runs. The picker that recovered from it was deleted rather than kept for a case
that cannot arise.

**The scope is a wire field, and it is new.** `adminScope: "context" |
"unrestricted"` on `provision/integration/0.3` — `context` (default) binds the
minted admin to the target context, `unrestricted` binds it to none, which is
what an ACL reads as a super-admin. Before it existed the VTA wrote
`allowed_contexts: vec![context]` unconditionally, so **a wallet could not come
out of provisioning as anything but a context admin** and the console had no
way to be granted what it needs. The ephemeral relayer's own super-admin-ness
was never inherited; it only ever affected context inference and inline context
creation.

**Two floors, and both are correctness constraints rather than version
preferences.** `@openvtc/trust-tasks` **0.17.4** is the first binding declaring
`adminScope` and the `context` / `adminScope` summary members; below it this
package cannot name them. `trust-tasks-rs` **0.18.3** is the first schema the
VTA can carry them under, and the VTA pins it as a floor for a reason worth
knowing here: its dispatch spine validates **outgoing** responses against that
embedded schema, not just inbound payloads. Against 0.18.2 the members are
emitted and then rejected by the agent's own guard, so a provisioning that
fully succeeded comes back `500 responseSchemaViolation` — not a dormant
feature, a broken one.

**The order of the two questions differs by scope, and that is forced.** The
grant command has to match the scope and only the operator can run it:
`unrestricted` prints `pnm acl create … --role admin` with **no** `--contexts`,
so the home context is asked *after* the grant, from the list the now-authorised
ephemeral reads (`OFFSCREEN_ONBOARD_CONTEXTS`, speaking as the ephemeral —
distinct from `OFFSCREEN_LIST_CONTEXTS`, which speaks as a holder that does not
exist yet). `context` scope prints `--contexts <id>`, so it must be asked
*before*, as a text field.

**`grant-command.ts` is a `.ts` module with tests because a printed string is a
security decision here.** Both ways of getting it wrong are silent: omit
`--contexts` and the operator grants the whole agent while the screen says one
context; include it for an unrestricted wallet and the provisioning is refused
after they ran a command they were told was right. It also ended a live bug —
the flow printed `--role super-admin`, which `pnm acl create` does not accept
(the roles are `admin`, `initiator`, `application`, `reader`; super-admin is the
*shape* of an admin grant, not a role name).

**The command also names `--capabilities persona-holder`**, always for
`unrestricted` and opt-in for `context`. Since VTI #1673 no role — super-admin
included — reaches the holder's attribute pool; only an entry granted the
capability by name does, and the VTA carries it across the hand-off rollover
(#1573). It is additive, so it does not narrow the admin role; it is the *only*
capability the grant may name, since any other name there is a narrowing. Only
an unscoped operator may confer it, which is why asking for it moves
`needsSuperAdminOperator` for a context-scoped grant too.

**What is stored is what the agent said, never what was asked.**
`Connection.homeContext` and `Connection.agentScope` come from
`summary.context` and `summary.adminScope` on the reply. An agent that does not
implement `adminScope` ignores an `unrestricted` ask and writes a
context-scoped entry *while replying success* — indistinguishable from having
honoured it, except by the echo. Absent reads as `"context"`. On a connection
made before any of this, both are absent, and `WalletStanding` in
`setup-pane.tsx` says "not recorded" rather than guessing.

**What breaks it:** making `context` optional again anywhere on the path;
reading `adminScope` back from the request instead of the reply (`?? "context"`
is the fallback, never `?? opts.adminScope`); building the grant command
anywhere but `grant-command.ts`; offering inline context creation on the
context-scoped path (the agent's context-create gate is super-admin-only, so it
could only ever fail); or sending a context on an unrestricted `prepare`, which
would render as `--contexts` and scope the very ephemeral that then has to
confer an unrestricted admin. `tests/grant-command.test.mts` and
`tests/onboard-scope.render.test.mts` pin each of these.

## The wallet ships no operator authority — the console does

`@openvtc/pnm-core/admin` is operator surface: granting authority at an agent,
revoking it, destroying contexts. It is deliberately absent from the package
root barrel, and CI greps the built output for 17 of its task URIs.

That guard used to read "banned anywhere in `dist/`", on the grounds that a
wallet has no business shipping any of it. The **management console**
(`manager.html`) makes that statement false on purpose — administering the agent
is its whole job — so the guard was **narrowed, not deleted**: banned everywhere
in `dist/` *except* `manager.js`. Every wallet surface (service worker, content
and page-world scripts, popup, confirm, offscreen, options) keeps the property
the guard was protecting.

**The console is its own vite build** (`vite.config.manager.ts`,
`codeSplitting: false`). That is what makes "exactly one file may contain admin"
structural rather than a convention: the main build emits popup, options,
confirm and offscreen *together*, and Rollup is free to hoist shared code into a
common `assets/*.js` chunk that wallet surfaces load. Building the console alone
means there is no other entry to share with. A second CI assertion fails if it
ever emits more than one chunk, because the first guard names exactly one
exception and an extra chunk is a file nothing checks.

**The console holds no key material.** It composes typed documents with the
`admin/*` helpers and the offscreen document signs them, so an XSS there cannot
exfiltrate a key. This is why `admin/*` and `vta/contexts.ts` type their
envelope parties as `TaskParty` (`vta/channel.ts`) — just a DID — rather than
`Identity` and `RemoteDidcommEndpoint`: only `.did` was ever read, and a
surface typed on `Identity` can only be called from somewhere holding a private
key. The REST convenience wrappers (`vtaListContexts`, `vtaCreateContext`) still
take the stricter pair, because they *build a channel*, and a channel signs.

**Only `type` and `payload` cross the bridge.** `RUNTIME_MANAGER_TASK` carries
those two members and nothing else; `carrier.ts` strips the envelope the admin
helper built, and `offscreen.ts`'s existing `OFFSCREEN_REQUEST_TASK` mints the
real one and signs it. `core/src/vta/request-task.ts` explains why the device
must mint it, and that reasoning does not soften because the composer is an
extension page: a wallet that counter-signs a document composed elsewhere
attests to fields it never checked. Reusing that path also inherits transport
selection, `TransportHealth`, and the same-browser approver ceremony for free —
`offscreen.ts` needed no change at all.

**The relay is gated on `sender.url`, not `sender.id`.** Every content script
carries this extension's id, so `sender.id` cannot separate a page from an
extension surface. `isExtensionPageSender` compares against
`chrome.runtime.getURL("")`. Unlike the page-facing `RUNTIME_REQUEST_TASK`, this
one does **not** prompt per call — the caller is the operator driving their own
console, and twelve identical dialogs to render one screen is dismissal, not
consent. What stands in its place: the agent's ACL, its policy engine (a
`requireConsent` comes back as `ConsentRequiredError` and renders as a match-code
ceremony, never as a red string), and preview-then-confirm on every irreversible
action, showing the agent's own account of what would be destroyed.

**What breaks it:** importing `admin` from the package root instead of the
subpath; folding `manager.html` into `vite.config.ts` (a shared chunk then
carries admin into wallet surfaces); losing `codeSplitting: false`; adding
`RUNTIME_MANAGER_TASK` to `PAGE_FACING_RUNTIME_TYPES` or to `content.ts`'s
dispatch table; gating on `sender.id`; or widening the carrier to pass the
envelope through. `tests/manager-sender.test.mts`,
`tests/manager-surface.test.mts` and the two CI assertions pin each of these.

## The holder's own identity crosses the boundary one way, downwards

`persona/*` is two families wearing one prefix, and which half a task belongs to
decides which surface may hold it.

**The pool and the profiles over it are agent-scoped.** One person, one set of
facts about themselves, sitting *above* every trust context. **Bindings,
contacts and disclosure records are context-scoped**, because a persona lives in
a context and so do its counterparties. Nothing inside a context may read the
pool: the holder pushes a materialised projection down, and a context never
pulls. That is a rule about *direction*, not a permission — an access-control
failure over a readable pool discloses everything, while a pool no context can
address has nothing to disclose.

**The two halves live at two subpaths, and that is what makes the rule
checkable.** `@openvtc/pnm-core/persona` is the wallet's half: disclosure's
two-call gate, contacts, read-only bindings, renderers, and context-local
profiles. `@openvtc/pnm-core/admin`'s `persona.ts` is the holder's half — the
attribute pool, profiles, `binding/set`, `correlation/analyze`,
`disclosure/history` — and the agent gates all ten on the
**`persona-holder` capability, granted by name**. No role carries it: not a
context admin, and since VTI #1673 not an unrestricted one either. A guard
reading "is this an administrator" — or "is this an admin with no context
restriction", which is what the agent used to test — passes exactly the
credential it refuses. The console's `holdsPersonaHolder` reads
`auth/whoami`'s effective `capabilities` and exists so a pane can *explain* the
refusal (with the `pnm acl update <did> --capabilities persona-holder` that
fixes it); it never decides.

**Only `manager.js` may carry the holder's half.** CI greps `dist/` for those
ten URIs with `manager.js` excluded, exactly as it does for `admin/*`. The
console administers the agent and its operator can hold the credential these
tasks need; every wallet surface acts as a party inside a context and cannot.
A **second** assertion checks the console still *has* them, because narrowing
the guard gave a leak two shapes: a wallet gaining them, and the console losing
them to a dropped import or a tree-shake — the second being a persona pane whose
buttons do nothing, behind a smaller bundle and a green build.

**A page may not drive any of it, either half.** `page-task-policy.ts` refuses
the whole `persona/` prefix with a reason that names the route that does exist.
A page is a verifier, and `requestTask` hands the VTA's reply straight back to
the caller — so one vague prompt would otherwise buy a site the holder's name,
address and phone number without showing them any of it.

**The pane is a picture, and its words are fixed.** `panes/persona.tsx` loads
the pool, the faces and every context's bindings, builds `identity-graph.ts`'s
model, and shows either the guided setup (`persona-setup.tsx`, while the holder
has no face) or the identity map (`persona-map.tsx`). What lights up when
something is selected — an attribute's reach runs *down* to the contexts it goes
to, a context's runs *up* to the attributes it holds — is computed in
`identity-graph.ts` and tested; the component only draws. The on-screen words are
an **attribute**, a **face**, a **context** and a persona that **wears** a face,
per `design-docs/persona-vocabulary.md`. The word for a value the holder keeps is
the spec's own: *fact* asserted a truth the model cannot promise — the card said
it directly above a provenance line reading *you said so* — and `fact` was
already spent on `vtc-service`'s verified policy inputs, very nearly the opposite
meaning in the same product (#191). It is banned from screen copy, and
`manager-holder-gate.test.mts` checks. The remaining spec words (`profile`,
`binding`, `materialise`) stay in code and off the screen. Add copy in those
words, or change the document first.

**Every editor opens as a popover, anchored to what was clicked.** This was
the console's loudest defect and the fix is structural, so it is worth knowing
before touching a form. Editors used to render at the *end* of the map's JSX —
after the attributes, the faces, the divider, the contexts and the selection
strip — which on a populated wallet put the first field around 1700px down a
2450px scroller whose `scrollTop` never moved, with focus left on the button.
Pressing *Add an attribute* changed nothing a person could see; the list and
worlds screens instead *replaced* the list, so the thing being worked on
vanished. `popover.tsx` is now the one behaviour: positioned `fixed` against
the anchor (measuring against a scroll container means knowing which one, and
being wrong glues it 800px away), focus moved into the first field, `Escape`
closing it and returning focus. An `Editing` state therefore carries the
element it was opened from — that is not decoration.

`Panel` reads `ChromeProvided` and drops its own border and padding inside one,
rather than four editors each learning where they are being shown. And
`[role="dialog"] *` sets `min-width: 0` in `manager-theme.css`, because a grid
item's default `auto` refuses to shrink below its content and one long help
paragraph sized the editors past the popover's edge.

**Worlds live on the map, and the Worlds tab is gone.** A grouping you cannot
see beside the things it groups is a list of names, and arranging faces on one
screen while looking at them on another is the same act performed twice. Faces
sit inside world bubbles and move by dragging; `worlds.tsx` is now only the
editor the popover mounts. The view toggle is **Map / List / Released**, and
`Released` is a promotion rather than an addition: the disclosure history is the
biggest privacy answer this product has and it used to be a footer under every
other view.

`movePlan` (`world-model.ts`) owns a move, and the **order is the reason it is a
function**: `persona/world/put` replaces, and the agent refuses to place a face that is
already placed, so the source is rewritten without it before the destination is
rewritten with it. Every write carries live membership via `seedMembership` — a
put echoing a dangling id is refused `unresolvedReference` and leaves the world
uneditable (plugin #216).

**A card is closed until it is selected.** An attribute card draws its type and
one of three words — `shown`, `hidden`, `held back` — and never the value;
selecting it expands it in place. Those three stay three: *hidden* is a value in
hand behind a mask, *held back* is one the agent never sent, and collapsing them
is exactly the defect the reveal path exists to end, one layer up. The detail
strip **no longer renders the value at all**: two `AttributeValue`s for one
attribute is two *Show* buttons and two reveal states, and the second is always
the one that stops being maintained.

**The detail strip is pinned to the bottom of the pane.** Same defect, arrived
at from the other side: the strip is the last element of a document two or three
screens tall, so selecting anything put its *Edit* and *Delete* below the fold —
clicking a face looked like it had merely highlighted something. `position:
sticky` rather than `fixed`, because the strip belongs to the pane and must not
hang over the rail or the context column. It is capped at `46vh` and scrolls,
and it carries its own dismiss, since "click the card again" stopped being the
only way out the moment it became persistent.

**What breaks it:** rendering an editor inline again, or as a mode that replaces
the list; dropping the anchor from `Editing`; unpinning the strip, or letting it
grow past its cap; re-adding a Worlds pane; reading
`.faceIds` off a world to build a move instead of `movePlan`; drawing a value on
a closed card; or letting the strip render one again.

**Colour on the map carries three things, in three channels that never
overlap.** The **border** is selection and reach; the **inset stripe** on an
attribute card and the dot on a face's chips are its claim-type family; the
**pills** are status. A world's colour is a **fourth** categorical set and it
does not touch any of those: it is the *ground* of the bubble the faces sit in,
plus a 6px dot on an attribute card — surfaces the three channels do not use.
Putting a world hue on a card border or in a pill is what breaks this.

Reach is drawn in two hues rather than one because
`reachOf` was always asymmetric and the single accent hid it: down is a copy
**leaving** the holder (`--m-act-data`, borrowed from the contexts band it ends
in), up is what a context **holds** of them (the accent). `Flow` is computed in
`identity-graph.ts` with the rest of the model, so the component still only
draws. The family hues (`--m-fam-*`, `manager/attribute-family.ts`) are
**categorical**, the same species as the act colours in `manager-theme.css` and
bound by that file's rule: `--w-ok` / `--w-warn` / `--w-danger` stay the only
colours that mean anything. `familyOf` groups **only** roots the **agent's**
registry declares and this console has placed (`PLACED_ROOTS`) — a family the
agent serves that this build predates is `unregistered`, which is the honest
answer for one rather than a gap. It groups only roots the registry declares — `profile.*` and `employer` are `unregistered`, not a
"profile" family invented here — and no family's words may claim the colour
protects anything, which `manager-attribute-family.test.mts` asserts directly.

**A context is one of four things, decided once.** `standingOf` /
`tallyContexts` (`identity-graph.ts`) answer `known` (a persona wears a face),
`identified` (a persona is present wearing nothing), `unreadable`, `absent`.
`identified` is a real state, not a rounding error: `persona/binding/list/1.0`
enumerates the personas *present* in a context and carries `bound` separately,
so unbinding a face leaves the persona — that context still knows an identifier
of the holder's and can address it, while holding none of their attributes. The
header, the band and the fold row all read this one predicate. They used to use
three different tests, which is how the live console came to say "known in 1 of
12" above two cards with ten folded away — and the state itself had no words on
screen at all.

**What breaks it:** counting contexts anywhere but `tallyContexts` (the numbers
stop closing, and the one that is wrong is the one nobody re-checks); folding
`identified` in with `absent` (an identifier the holder has out there,
disappeared); painting reach in one hue again; putting a family hue on a card
border or in a pill; adding a `--m-fam-*` for something that is *state*; or
giving `familyOf` a prefix rule the registry has not declared.

**Sensitive values are hidden from the screen, and that is all it is.**
The claim-type table is **read from the agent**, through
`persona/claim-types/list` — `@openvtc/pnm-core/persona`'s `listClaimTypes`,
loaded by `panes/persona.tsx` beside the pool and threaded down as a prop.
`manager/claim-sensitivity.ts` used to carry a vendored copy; the copy was
*correct*, which was never the problem. A copy of a table two repositories do
not own costs a re-sync pull request against each on every change, and can only
describe the tokens its own build knew about — an agent serving an extension
type is invisible to a client shipping its own.

**Resolution lives in core** (`resolveTreatment`), beside the served table, and
the strictness orderings come from the agent — so "more protective" means the
same thing on both sides, and a maintainer adding a stricter mask style is
honoured without a rebuild. An axis value this build does not recognise is
treated as **most** protective. `treatmentFor` still applies the holder's
decision over that answer, unchanged: only the axis they decided moves, and a
*declared* token's mask never does.

**`null` is a real state and it fails closed.** While the table is in flight
every value is masked and every attribute groups as `unregistered`, attributed
to the registry rather than the holder — claiming `source: "holder"` for a
default would put their name on one. There is deliberately no compiled
fallback: a stale copy resolving a token the agent has since tightened is the
failure the registry exists to end.

An unregistered or `x:` token resolves to the conservative default
(`high`/`full`) per §4 rule 3. The prefix walk **is** rule 3 and it only ever
*tightens*: an unregistered token takes the more protective of its longest
registered prefix and that default, per axis — so `payment.giftCard` inherits
`payment`'s gating and cannot be escaped by inventing a token, while
`name.somethingNew` does **not** inherit `name`'s `none` and stays masked. (This
note used to say there was deliberately no walk, which was true of the table
before the registry gained one in trust-tasks#377.) A local rule that walks in
the *loosening* direction is still the thing to refuse.

**The mask is not the control. The request is.** Masking a value already
fetched defends a shoulder, a screenshot and a screen share, and nothing else —
never say more than that about it. The control that matters is on the read path,
it now exists, and the console uses it: `includeSensitive` on
`persona/attribute/list` (trust-tasks 0.17.4). The pane lists with
`includeValues` and **without** it, so the plaintext of every `sensitivity: high`
attribute is genuinely not in the page, and *Show* is the request for one —
`manager/reveal-value.ts`, narrowed by `typePrefix` to that attribute's type and
matched back by `attributeId`, because there is no `attribute/get` and a type can
have siblings. *Hide* then **drops** what was fetched rather than covering it.

Before this the console never sent the member, so the agent answered with the
metadata of every sensitive attribute and the plaintext of none — and the pane
drew a mask over the placeholder. A card read `••••` beside a *Show* that
revealed "not requested", under a line promising the agent "has already sent
this value here". Two states, one shape on screen, and the reassuring one was
the lie.

**What breaks it:** setting `includeSensitive` on the pane's own listing (three
lines, every *Show* instant, and every card and passport number the holder owns
sitting in a React tree because a button *might* be pressed — the decorative
version with extra steps); masking a withheld placeholder, which claims a value
is being held back when none arrived; matching a reveal by position rather than
`attributeId`; or a *Hide* that only covers what a press fetched.

**The holder outranks the registry, and "not decided" is a state.**
`sensitivity` and `release` are per-attribute members that are present **only**
where the holder chose one; absent means the claim-type registry answers.
`treatmentFor` applies the first over the second and reports which spoke, so a
pane can say *you decided* without ever putting the registry's answer in the
holder's mouth. The editor offers three options per question, and *let your
agent decide* writes the member **absent** — never the resolved default, because
`persona/attribute/put` is a **replace** and freezing today's answer means a
later tightening of the registry protects every new attribute and leaves this
one exposed. The same replace semantics are why an editor must send back the
decisions it loaded: omitting them silently cleared the holder's gate on every
save, and nothing in the response said so.

**One narrow exception, and it is the reason the feature works at all.** A
holder's `sensitivity` moves that axis only — a declared token keeps the
registry's mask (§3.3: the axes are independent, and `phone.mobile` stays
`•• 25` however the holder marks it). For an **unregistered** token there is no
such statement to respect: `UNREGISTERED` is one conservative answer covering
both axes precisely because nobody had reasoned about the token, so the holder
deciding is the decision it stood in for, and the mask follows them. Without it,
marking your own `profile.github` as showable still drew four bullets, by a rule
justified only by nobody having looked.

**Masking follows the mask style, not the sensitivity.** They are independent
per §3.3; `maskedFact` gated on `high` anyway, so `email.*` (`normal` /
`emailLocal`) was called hidden by `isSensitive` and drawn in full by the
renderer — a promised *Show* button that never appeared.

**A decision does not wait for the table.** `treatmentFor` applies the holder's
`sensitivity` first, before it looks at the registry at all — §4 rule 1 makes
their answer win, so where they gave one there is nothing to combine and nothing
to wait for. It used to return the fail-closed floor for a missing registry
*before* reading the override, which meant an agent that does not implement
`persona/claim-types/list`, or failed to answer once, silently overruled every
choice the holder had made about their own values. The mask axis still keeps a
*declared* token's registry mask; with no table, whether the token is declared is
unknowable and the holder is the only evidence there is.

**A missing table is not a statement about a token.** `source: "unknown"` and the
`unknown` family exist so the screen can say *your agent has not said* rather
than *your agent's table does not declare these* — the second is a claim about
the tokens that nobody checked, the same error as reporting an unreadable
context as an empty one. `persona.tsx` surfaces `registry.error` in a note (it
used to swallow it on the reasoning that "the same agent answers both", which is
false: they are different tasks and a live wallet listed its pool perfectly while
serving no table), and `reloadAll` reloads it — left out, one failure kept every
value masked for the life of the tab.

**An editor may not write a value it never held.** The pane lists without
`includeSensitive` — the point of #194 — so an existing sensitive attribute
reaches the editor with `value: undefined`, `rawValue` turns that into `""`, and
`attribute/put` **replaces**. Opening a withheld attribute to change its label
or its visibility therefore wrote an empty string over a value the console had
never seen, silently and unrecoverably: there is no `attribute/get`, no version
history, nothing to restore from. `AttributeEditor` now fetches the value on
open (the same one-attribute request *Show* makes) and, separately, refuses to
save while it is neither loaded nor typed. Two mechanisms on purpose — the fetch
is the convenience, the refusal is the property.

**The holder's decision has to reach the copy, not just the original.** A claim
inside a face or a binding carries no `sensitivity`; the decision lives on the
pool attribute it was materialised from, above the boundary those panels sit
below. `decidedSensitivity` matches a resolved claim's `attributeId` back to the
pool, so "what someone would receive" answers the way the card does. An
**inline** claim has no `attributeId` and no pool ancestor, so the registry
answers for it — the right answer, not a gap.

**What breaks it:** a control that writes `raw` without going through
`editValue` (the guard then reads a typed value as one nobody typed); dropping
either half of the editor's protection; rendering a claim without the pool where
one is in hand; writing a resolved default into `sensitivity` or `release`;
an editor that omits them and so clears them; treating absent as `normal`
(`treatmentFor`'s `source` is the difference); extending the unregistered-mask
rule to declared tokens; or gating a mask on `sensitivity` again.

**A `release: stepUp` disclosure is refused, and the refusal is returned rather
than thrown.** `payment.*` and `gov.*` resolve to `release: stepUp` in the
registry, so the agent refuses `persona/disclosure/present` until it holds a
fresh approval **bound to that `previewId`** — bound to the session, "each
time" would mean "once per login". `presentDisclosure` therefore returns
`Disclosed | DisclosureStepUpRequired` rather than a `Disclosure`, on the same
reasoning as `ConsentRequired` in `vta/request-task.ts`: a refusal carrying
what the holder must act on is the worst thing to let propagate as an error.
The union landed **before** any surface drove a disclosure, which is the cheap
moment — after N callers exist it is a breaking change to each.

**Match it on the top-level `code`, not `details.reason`.** This is the one
asymmetry with the consent refusal next door, and the reason
`persona/step-up.ts` says so twice: `ConsentRequired` rides in `details`
because the VTA rejects it as the standard `taskFailed`, while
`persona/disclosure/present/1.0` declares its own extended code and the agent
emits it at the top level. Looking in `details` for this one finds nothing and
the flow dies silently — exactly the defect the consent path already shipped
once.

**Everything the holder is shown comes out of the signature.** The refusal
carries an agent-signed approve-request whose `ext` names the verifier, the
claim types and the purpose; the unsigned half of the refusal carries no
authority. `verifyDisclosureStepUp` adds the check
`verifyStepUpApproveRequest` cannot know to make: **the `previewId` inside the
signature must equal the one the refusal named**, or the holder read a prompt
describing one disclosure and authorised whichever the signed document meant.

**The verify/sign half of the step-up ceremony lives in `vta/step-up.ts`, not
`rp-login/`.** Two unrelated callers need it — the did-hosting RP gets its
approve-request from a REST `start`, `persona/` gets one inside a Trust-Task
refusal — and `rp-login/` and `persona/` are the same layer, so neither can
import the other. It moved *down* rather than earning a boundary exception or
a second copy. `rp-login/step-up.ts` re-exports every name, and
`tests/rp-login.step-up.mjs` passes unchanged, which is what says the move was
non-breaking.

**Reveal lives in `AttributeValue`'s own state**, per value, and nowhere else. Lifted
to the pane and keyed by fact id it would be a store of "things unhidden" that
outlives the card the person was looking at and is one refactor from a *Show
all*. Component state cannot become that: it dies with the element, so leaving
the pane re-hides everything — `persona-pane.render.test.mts` mounts twice to
pin exactly that, since every sticky implementation passes a single-mount test.

**What breaks it:** reading `presentDisclosure` as returning a `Disclosure`
again, or catching the refusal and rethrowing it; matching the step-up code in
`details.reason`; rendering the verifier or claim types from
`unverifiedApproveRequest` instead of the verified `context`; dropping the
`previewId` cross-check; moving the verify/sign half back up beside the RP
flow; a surface that formats a value itself instead of rendering
`AttributeValue` (the second surface is always the one added later, and a value
masked on the card and printed in the strip is masked nowhere); greying a mask
with `c.faint`, which is this pane's word for "the agent sent no value" and so
makes a fact the holder has look like one they do not; reintroducing a compiled
table as a fallback for a registry that has not loaded; or letting a UI string
imply the console does not hold
what it hides.

**A listing is read to the end, and that is the client's job.** Every
`persona/…/list` task is cursor-paginated, and the specification is explicit: a
producer MUST NOT infer exhaustion from a short page — only an absent
`nextCursor` means the end. `personaAttributeList`, `personaProfileList` and
`listBindings` returned the first page and dropped the cursor, which nothing
downstream could detect, because a short array is indistinguishable from a
complete one: past the agent's page size (100 by default) the identity map drew
a face pointing at attributes that were not in its own list, under counts that
agreed with each other because they counted the same truncated array. All three
now follow the cursor through `collectPages` (`core/src/util/pages.ts`), and
`listBindings` returns a document with no `nextCursor` because there is nothing
left to fetch. `limit` on those calls is the **page size to ask for**, never a
cap on the result.

**The bound throws rather than truncating.** `MAX_PAGES` guards against a far
side that will not end — a cursor that repeats, or a pool beyond anything a
picture can draw — and returning what had been collected would reintroduce the
defect one layer down and with a longer array. It is set high enough (50 pages,
25,000 records at the maximum page size) that reaching it means a fault rather
than a large pool.

**What breaks it:** reading `.attributes` / `.profiles` / `.personas` off a
single response again; treating `limit` as a cap; or catching the bound's error
and returning a partial list.

**The console's components are rendered in tests, and this is how.**
`tests/harness/` holds module hooks and a DOM so `node --test` can mount a
pane. Two things it does that are not obvious: it resolves a `./thing.js`
import to `thing.tsx` (the sources use TypeScript's `Bundler` resolution, which
Node does not implement) and transforms JSX with **esbuild** — not
`typescript`, whose 7.x JS API is the native port's small surface with no
`transpileModule` on it. Tests are `.mts` and cannot contain JSX, so compose
with `h(Component, props)`; calling a component runs its hooks outside React
and dies on the first `useState`.

Three sharp edges in the harness itself, each of which failed silently before
it was fixed. **`.ts` goes through esbuild too**, not Node's own stripping:
Node's mode is *strip-only* and refuses a constructor parameter property
(`webauthn-prf-wrap.ts` has one), which surfaces as a parse error in a file the
failing test never mentions. **`react-dom` is imported after a DOM exists** —
it decides `canUseDOM` and probes `isEventSupported("input")` at module scope,
and with those false its change plugin falls back to an input-event polyfill
that infers edits from keystrokes. Clicks keep working, so buttons, radios and
checkboxes are all fine and only *typing* goes quiet: the field shows the text
and the component's state stays empty. **`type()` clears React's
`_valueTracker`** for the same reason a hand-set `checked` does not work on a
checkbox — React drops a change event whose value matches what it last saw.

The fake agent answers **by task URI** and *throws* on a task the test did not
name, because a pane asking something unexpected is the thing worth noticing.
It returns the relay's real envelope (`{ok, result: {kind: "accepted", …}}`),
so a pane that mishandles a real response cannot pass. Drive checkboxes with a
click rather than assigning `checked` — React reads the click, and a hand-set
value looks like a tick to the test and like nothing to the component.

Every test in `persona-pane.render.test.mts` is a bug that reached the live
console and was invisible to both the type checker and the tested models
beneath it: a `ref` that looped the renderer, a form that opened empty, a
picker offering another context's identifiers. Add a rendered test when a bug
is one a person would see and a model would not.

**What breaks it:** putting a pool task in `core/src/persona/` or the root
barrel; importing `@openvtc/pnm-core/admin` from a wallet entry; testing
`hasRole(authority, "admin")`, or an empty scope list, where a persona task is
concerned; relaxing the
guard to allow more than `manager.js`; or deleting the presence assertion
because it "duplicates" the exclusion one. `packages/core/tests/admin.persona.mjs`
pins the client shapes, including the two the wire depends on: a `value` is sent
as the JSON it is rather than wrapped in an object, and a `profileId` of `null`
is an unbind rather than an omission.

## Data rooms: custody on screen, and a second family a page may not drive

`@openvtc/pnm-core/rooms` is subpath-only — deliberately **not** in the root
barrel, the same discipline `admin/*` and the persona pool follow — and
`manager/panes/rooms.tsx` is the one surface that uses it.

**The rooms family is split across two recipients, and the split is the design.**
`rooms/keys/*` terminates at the **member's own VTA** (their key holder) and
`rooms/owner/*` at the **owner's**; everything else — `create`, `records/*`,
`epoch/*` — is served by the room's **host**, which holds ciphertext it cannot
read. `RoomsCaller` names the two parties for exactly this reason, and
`tests/task-surface.mjs`'s `NOT_IN_SDK` records which half is which: a
host-served verb gaining a `vta-sdk` constant would mean the boundary moved.

**The pane lists key custody, and must never present it as membership.** The two
sets differ in both directions: a room whose Welcome never arrived is absent
though a perfectly good membership credential is held, and a VTA not yet told of
a removal still lists a room it can read and can no longer write to. Authority is
the host's decision, taken from credentials the room issued.

**Two epochs per room, because neither alone is a diagnosis.** `epoch` behind the
room's own means a commit was not delivered; `earliestReadableEpoch` equal to
`epoch` means the epoch key chain has not arrived. Different repairs — and a
member shown only "you can't read this" reads a pending delivery as lost history.
`standing()` maps the pair to the three answers and
`rooms-pane.render.test.mts` asserts each against the words on screen, not
against the function.

**A page may not drive `rooms/*` either**, and the owner verbs are the sharpest
case `page-task-policy.ts` has: they mint credentials in the **room's** name, so
one generic prompt got past an owner is a site issuing itself membership — or
authority to admin the room — and the room would be right to honour it.
`keys/open` returns plaintext the room withholds from its own host, and
`keys/list` is that member's view of what they belong to. The refusal is the
whole family because the boundary is "a page is not a member", not a judgement
about particular verbs.

**Every surface that shows a sealed record verifies it first, with the one
verifier.** `verifyRecordBody` (`@openvtc/pnm-core/rooms`, module
`rooms/record-body.ts`, re-exported from `rooms/files`) applies
`SealedRecordBody`'s *Reading* rule: the author's proof for `assertionMethod`,
the room, key and the version the body was sealed at (`readSealedVersion` for a
`rooms/keys/read` answer), and on an `attributed` room the host's author equal
to the signer. The records pane, the page view (`readView`) and the file engine
all go through it, and each passes `bodyStoredAt` and a `resolveDidAt`
(`resolveDidDocumentAt`, `@openvtc/pnm-core/did`; one
`memoResolveDidDocumentAt()` per listing, since a historical resolution
re-verifies the whole log): for a did:webvh / did:scid author the proof is
checked against the document as of then, and a failure — or an author with no
document yet (`E_DID_VERSION_NOT_FOUND`, a `null` answer) — is refused, not a
placeholder. A body that fails shows none of its content; "signed" is
said only of one that passed, and is worded apart from the host-listing
verdict. Its member list is the released schema's exactly
(`RECORD_BODY_MEMBERS`, pinned by `tests/rooms.record-body.mjs`): a member is
added when the schema that defines it is released, not from a draft.

**What breaks it:** exporting `rooms` from the root barrel (its URIs then reach
the service worker); sending a `keys/*` task to the host or a host verb to the
VTA; drawing a failed listing as an empty one ("this agent holds keys to no
rooms" is a claim, and an agent that did not answer has made none); or rendering
one epoch and calling it the answer.

**Files, and the console's writes, are the rooms flows the wallet runs against
the host itself.** Records are read *through the agent* (`rooms/keys/{browse,read}`): the console's bridge
carries only `type` and `payload` to the wallet's own VTA, so the agent makes the
host call. Files cannot go that way — their bytes must not pass through the VTA
— so the offscreen document calls the host directly (`RoomHostChannel`: HTTPS to
the host's `TrustTaskHTTPS` endpoint, no bearer, the reply believed only once it
is signed by the host, threaded to the request and addressed to its issuer).
The flow is `@openvtc/pnm-core/rooms/files`'s `putRoomFile` / `getRoomFile`,
step for step the CLI's `pnm rooms file put` / `get`, so a file either writes
opens in the other. The host's origin needs a just-in-time host permission,
requested in the console's click (`prepareRoomFiles` → `requestOriginPermission`).
Key handling is in "Key material never reaches a browser" below.

**Writing and curating records from the console take the same road.** A new
note, an edit (`replaces`: the version read, so the host refuses an edit over
someone else's) and a retraction (`rooms/records/curate/0.1`, `retracted`) are
`note` and
`curate` opens on the room-files port, run by the offscreen document as the
member (`writeSealedAsMember` / `putCleartextAsMember` / `curateRecordAsMember`)
— sealed or in the clear as `rooms/info` says, never assumed. The console
(`rooms-record-actions.tsx`) says *Retract*, never *Delete*: the body is dropped
and a tombstone with the member's reason stays, and anyone who read it may still
have it; a reason is required. Editing needs `write`, retracting `curate`, which
`write` does not imply; an action the place's agent says it lacks
(`HeldRoom.actions`) is shown as such, not offered.

**Members' names are records, read by their own rules** (`memberProfile`,
`rooms/_shared/0.3`, trust-tasks-tf #1035; `rooms/member-name.ts`).
`assembleRoomRecords` takes them out of every conversation, library and count
and returns `names` by author: the version of that author's name records the
host stored most recently (`bodyStoredAt`, else `updatedAt`), none where it is
empty, retracted or refused. A name
applies to its author in that room only. The pane shows the member's own
contact petname first (`useContactPetnames`), then the room name — in quotes,
never beside a check mark, with a DID fingerprint where two would read the same
(`authorLabels`) — then the DID. Writing one (`writeMemberNameAsMember`, the
`name` open on the room-files port) reads the room's profile as the member and
refuses before anything is sealed or sent unless `recordMembers` lists both
`kind` and `memberProfile`; it seals at `rooms/keys/seal/0.3` and puts in the
clear at `rooms/records/put/0.5`, over the member's own record where one is
held.

**The #1038 amendments.** Rule 2 is the whole rule for an author with several
name records: the most recently stored current version wins, ties to the greater
version, never the first a reader met. A version one member wrote over another's
record is the writer's own claim (never the original author's), weighed like
any of theirs. Names that would read the same after NFC and case folding, **or
whose UTS #39 skeletons are equal**, carry a fingerprint (`rooms/confusables.ts`,
over Unicode's own `confusables.txt`, generated whole by
`scripts/sync-confusables.mjs` and pinned by its SHA-256). Before a name is
found an author is the member's petname or a shortened DID — never a name from
the DID document, a directory or another room. And a write from the console
that lands more than 500 versions past the member's name record writes the name
again (`rewriteMemberNameAsMember`: same key, same name, `writtenAt` kept, no new
`editedAt`); the portal's writes do not, since the wallet holds no copy of the
room's records there.

**An open room learns of changes through the member's VTA** (`rooms/keys/watch/0.1`,
`rooms/keys/changed/0.1`, trust-tasks-tf #1040; `@openvtc/pnm-core/rooms`'s
`watch.ts`, the console's `manager/room-watch.ts`). The wallet cannot arm
`rooms/watch` itself — it may not present as the member, and its sessions have
no address a host can reach (trust-tasks-tf #1036) — so it asks its VTA, which
arms each room as the member at an address of its own and passes the host's
signal on as `rooms/keys/changed`, through the mediator where the wallet already
collects from it, like `task-consent/granted`. The offscreen document accepts
one only from its own VTA as the transport proved it, and only when the payload
is the closed schema's (`parseRoomsKeysChanged`), and hands it to the console's
pages (`RUNTIME_ROOMS_KEYS_CHANGED`), which take it only from `offscreen.html`
and only for a watch they armed (`RoomWatcher.accept`); anything else is dropped
silently. Each open records pane holds its room's watch: armed after the first
read at the version read, gathered into one request per VTA, member and host (64
rooms at most), re-armed only after the read a signal causes, and cancelled when
the pane closes. A signal is answered by listing from the watermark and
batch-reading what changed (a `lastPrune` past the watermark rebuilds from a
full listing). Unread is the reader's decision after reading
(`unreadMessages`): a message, not the member's own, current, whose host
`createdAt` (else `updatedAt`) is after the member's read marker
(`room-read:<vtaDid>|<member>|<roomId>` in `chrome.storage.local`, never sent).
The pane shows the count, and a hidden console raises one notification whose
words are fixed (`UNREAD_NOTIFICATION`) — no room, author or text. Polling stays
as the fallback: every minute while no watch covers the room (the VTA refused,
does not serve the task, or the room was refused — quietly), every ten minutes
while one does.

**What breaks it:** showing anything because a signal arrived rather than
because reading found it; putting a room, an author or message text in an OS
notification; re-arming without reading, or on every poll; accepting a signal
from a content script (it carries the extension's id) or for a watch not armed;
or arming as the wallet's own key at a host (`rooms/keys/act` with an address).

**Archive and restore are offered; pin is not.** Every curation moves the
record to a new version (vti-rooms `curate_record`), and a sealed body is bound
to the version it was sealed at (`RecordLocation`) — so the host keeps that
version beside the record (`SealedRecord.version`, trust-tasks-tf #816) and the
VTA opens it there (VTI #2185). Before that, archiving a record in a sealed
room left it unreadable to every member, which is why these were withdrawn
once. Archiving keeps the body, so it takes one click and no reason; a
retraction drops it, so it is confirmed and asks why. Pinning stays off because
the listing does not say which records are pinned.

**The member is the persona, never the wallet** (VTI `data-rooms-files.md`
§8.5). A room admitted the member's persona — a DID their VTA holds — and the
wallet holds none of its keys. So every request the host receives is built here
**unsigned** and completed by the VTA as the persona (`rooms/keys/act`,
`@openvtc/pnm-core/rooms`'s `actAndSend`), then sent unchanged
(`RoomHostChannel.sendCompleted`); a record body is signed by the VTA as the
persona and sealed in one call (`rooms/keys/seal/0.2`, `signAsPrincipal`). The
one exception is a proxied upload's chunks, commit and abort, signed by a
`did:key` minted in the offscreen document for that upload alone
(`rooms/blobs/upload/*/0.2`'s `uploadKey`) and dropped after. The wallet's own
DID is only ever the caller of the VTA tasks; a host never sees it. Transfers
from the browser are **proxied**: begin omits `directParts` and get asks
`direct: false`, because a direct target is on the storage provider's origin,
which the extension holds no permission for.

**What breaks it:** signing a host-bound room request with the wallet's key
(the host would record the wallet's `did:key` as a member and author);
`rooms/keys/present` for the wallet's own DID on a member's path (it is for
delegation, not for being the member); sending a completed document on any
channel but HTTPS (DIDComm and TSP consumers require the sender to be the
signer, and the socket is the wallet's); or accepting a completed document
without checking it is the request that was built (`roomsKeysAct` does).

## A portal page uses rooms through the wallet's own methods (P7b)

`window.vtaWallet.rooms.{list, choose, forget, info, browse, read, conversation,
putNote, putMessage, react, unreact, watch, getFile, putFile}` is how a community's member portal shows a member their rooms
(VTI `data-rooms-files.md` §8.5). It does **not** loosen "a page is not a
member": `requestTask` and `signTrustTask` still refuse the whole `rooms/`
family. The methods fix the verb, run the flow in the extension, and return
views the wallet built (`PageRoomView`, `PageRecordView`, … in
`bridge-protocol.ts`) — never a task reply, a presentation, a signed document
or a key. The gates are `room-page-background.ts` (`RoomPageGates`), the rules
`room-page-policy.ts`, the work `room-page-offscreen.ts`. `conversation` hands a
page the room as the reading rules show it (`assembleRoomRecords`), read and
verified by `recordInputFromRead` — the console's own path, so a portal and the
console never disagree about who said what.

**Four gates, in order, before the offscreen document does anything.** (1) The
call is well formed. (2) The page is the community's portal: every call names
`hostDid`, and the page's **browser-attested** origin must equal the origin of
that DID document's first usable `SignInPortal`, resolved and verified as the
trigger-link sign-in does (domain-linked contacts also need their DID
Configuration); host requests go to the same document's `TrustTaskHTTPS`. (3)
The member shared the room with that origin. (4) A write is confirmed — the
two exceptions are a reaction under a live reaction grant, and a message or
reaction under a live session grant (both below).

**Rooms are shared by the member, one by one, because nothing else can say
which rooms a community hosts.** A room's DID names no host (deliberately: a
room may be registered with several), and `rooms/keys/list` returns identifiers
only. So `choose` opens `confirm.html?kind=room` listing the rooms the VTA
holds; the member ticks those that belong; each is confirmed with the host as
the member (`rooms/info`) before it is shared; the selection is the whole of
what is shared afterwards. A share is a grant `(origin, hostDid, vtaDid,
roomId)` in `chrome.storage.local` under `room-grants:`, for 30 days, listed and
revocable in the console's **Communities** tab, beside the room it shares
(`rooms-shares.tsx` reads, `rooms-communities.tsx` draws). A page asking
about a room it was not given gets one sentence whatever the reason.

**An open room is offered beside the listing, from the community's record.**
An open room has no group, so `rooms/keys/list` never names it: the member
reads it with the credentials the offer gave (`browse` / `read` present the
vaulted authority, no group needed), and `roomStanding` counts it joined. So
`choose` adds the open rooms the community's record says each identity is in
(`openRooms` → `admittedOpenRooms`: `state: admitted`, `visibility: open`), and
a page's list reports a share of one as `held` with no `epoch` — asked only
for shares the listing does not name, read each time and never kept, so a
removal stops counting at once. Without this, the portal shows an open room
joined while the share window can never offer it, and the console's lane stops
at "Joined: not yet" (`joinedOpen`).

**An open room takes notes in the clear, and lives apart in the console.** A
page's `putNote` on an open room writes `rooms/records/put/0.4` with
`cleartext` (`putCleartextAsMember`, completed as the member by `rooms/keys/act`
like every host request) — there is no group to seal under — after the same
confirmation, which says the note will be readable by the room's host.

**A page sends a chat message with `putMessage`, never a note without a
title.** `writeMessageAsMember` writes the text with no `title`, plus
`kind: "message"` and `writtenAt` where the room's profile lists them — so
every reader shows it as a message, and a room listing neither still shows the
untitled record as one (*Untitled records*, `shownKind`). It is confirmed in the
wallet's window like a note, worded as a message. Keep `putNote`'s title
required: a note and a message are different records, and a page choosing
between them says which.

**A page replies and reacts through the wallet, and only where the room takes
it.** `putMessage({ replyTo })` writes `inReplyTo`; `react` writes a record of
kind `reaction` (the value as `body`, naming the record — exactly what
`assembleRoomRecords` counts); `unreact` writes an empty version over each of
the member's own live reactions with that value on that record
(`ownReactions`), which only their author may. Before the member is asked, the
background reads the room's profile as the member (`recordMembers`) and
refuses with `recordMembersNotListed` where it does not list what the write
needs — a reply is never sent without `inReplyTo`, a reaction never as a
message. The confirm window shows the record answered or reacted to **as the
wallet read it** (`rooms/keys/read`, `glimpseOf`), never anything the page
said about it. Each reaction is confirmed like any write, with one bounded,
revocable exception: the reaction prompt offers an **unticked** box, "let this
portal add and remove your reactions in <room> for 30 minutes"
(`REACTION_GRANT_TTL_MS`). Ticking it sets `reactionsUntil` on the share itself
(`withReactionGrant`), so it is keyed exactly as the share is — origin,
community, VTA, room and member — and ends with it (`Stop sharing`, the page's
`forget`, a fresh `choose`, the share lapsing). While `reactionGrantLive`, a
`react`/`unreact` from that origin for that room runs with no window; gates 1–3,
the value checks and `recordMembersNotListed` still apply. It is never extended
by use, never set by anything but that box on an approval (`deliverConsentResult`
passes it only with `approved`, and `requestRoomConsent` only from a prompt that
offered it), and the console's Communities tab lists it with the minutes left
and a Stop. Notes and files are always confirmed; messages are, except under a
session grant.

**A session grant: "send messages and reactions in <room> without asking while
this room is open"** (`room-session-grant.ts`). The second bounded exception,
offered as an **unticked** box on a message's or a reaction's confirm, and only
while the asking document holds that room open. It is bound to **one page
document** — the tab and the browser's `documentId` (`pageSessionOf`, from the
call's and the watch port's `sender`), which a reload or navigation replaces —
and lives only while that document holds a `ROOM_WATCH_PAGE_PORT` on that room
(`roomOpened`: the last such port closing ends it). It covers `putMessage`
(a reply included), `react` and `unreact` for that origin, community, VTA,
room and member — never a note, a file or any other write — and gates 1–3,
`recordMembersNotListed` and the value checks still apply. It ends at the
earliest of: the port closing (leaving the room, reload, navigation, the tab
closing, the worker sleeping), `tabs.onRemoved`, the share ending
(`reviewSessionGrants` on any share change), 30 minutes with no write under it,
8 hours from the confirm however used, the wallet locking, or Stop in the
Communities tab ("Sends without asking while open"). More than 10 writes under
it in a rolling minute, or a message over 4,000 characters, is confirmed as
usual (the grant stays). It is held in the background's memory only — never
stored — and while any is live the action's tooltip names the rooms and its
badge reads LIVE (below a waiting approval, above an offer). The page can
neither ask for, see, nor extend one; `sessionGrant` crosses the consent window
only with an approval, from a prompt that offered it.

**A page learns a shared room moved over a port, never a broadcast.**
`rooms.watch` opens one `ROOM_WATCH_PAGE_PORT` per watch (the content script
relays `roomWatch` frames as it relays `roomFile` ones). The background checks
the port's browser-attested origin and the share exactly as for a call, holds
the watch in its own `RoomWatcher` (one per background, so two tabs share a
room's watch), arms it through the member's VTA (`rooms/keys/watch/0.1`, the
offscreen `watch` op) after each read the page reports, and passes the room's
`rooms/keys/changed` — taken only from the offscreen document — to the ports
that armed it, as `{ kind: "changed", latestVersion }` and nothing more, after
checking the share is still live. Closing the port (`stop`, the tab going)
releases it; the last release cancels it at the VTA. The page pings the port
every 20 s, which keeps the worker alive while it watches; a worker restart
closes the port, and the page watches again. **What breaks it:** sending a
room's signal through `RUNTIME_BROADCAST_EVENT` (it reaches every tab of every
origin); passing a signal for a watch no page armed, or after the share went;
re-arming on a signal rather than after the page's read.

**An open room's file carries its own key.** With no storage key to derive from, `putRoomFile` mints
32 random bytes for the file, seals the blob exactly as on a sealed tier, and
writes `rooms/records/put/0.4` with the manifest — `fileKey` included — in
`cleartext.file` and `blobs` exactly `[file.blobRef]` (`putCleartextAsMember`
with `file`). Every record, with a file or without, is `put/0.4`, and every
request the VTA completes as the member is `rooms/keys/act/0.10`, whose closed
table names it — one version of each, as the lock requires (VTI serves 0.3,
0.8 and 0.9 only for wallets that predate the cutover; 0.10 is 0.9's table plus
`vtc/rooms/memberships/list/0.2`). `getRoomFile` holds the key to the tier: required in an open
record's manifest, refused in a sealed body's; the opener is handed the
manifest without it, and nothing returns or shows it (`withoutFileKey` in the
records pane). An open record is not signed by its author, so the result says
`signed: false` and every surface says the file matched the digest *its record
states*, not one its author signed.

The
console's *My rooms* is key custody, so it lists the open rooms the member is in
in their own section (`openRooms` in `room-groups.ts`, from the communities'
offers, joined and open, not also held), and opens one as its records only
(`rooms-open.tsx`): `RoomRecords` takes a `RoomPlace` — room, member, actions —
which a held place and an open room both are.

**A share names the member it acts as, and every request for the page names
it.** One VTA can hold two members of one room — the community's own place in
a room the community owns, beside an administrator's own membership, or two
personas of one person. `rooms/keys/list` then lists the room once per member,
saying whose each entry is in `ext["org.openvtc.rooms"].held` (index for index),
and the VTA **refuses to choose** between them: `rooms/keys/act` takes the member
as the document's `issuer`, the custody tasks (`browse`, `read`, `open`,
`file-key`, `backfill`, `chain`) as `ext["org.openvtc.rooms"].member`
(`@openvtc/pnm-core/rooms`'s `memberExt`; `PersonaRoom.member` threads it). So
the share prompt offers one row per (room, member), and only as an identity the
member uses at that community — the principals of their `didSelfIssued` vault
entries naming its DID (`membersAt`, the sign-in flow's own listing) — never as
the community's DID itself. A page's `choose({ member })` only picks among those.
Where two remain, the member picks; one member per room; the button counts the
ticks. The grant stores the member (`RoomGrant.member`), and a grant without one
is not in force: the page asks again rather than the wallet guessing. The
console's rooms pane draws one **card** per room and says when it is held more
than once; its detail acts as one place at a time, chosen in an *Acting as*
switch, with everything under it keyed by `heldRoomKey` and naming that place's
member (`rooms-detail.tsx`).

**Where a room was last found is a hint the console keeps, not a host the agent
keeps.** The agent deliberately holds no host for a room, so the pane used to
ask for one on every visit. `room-hosts.ts` remembers, under
`room-hosts:<vtaDid>` in `chrome.storage.local`, a host this console created
the room at or that answered a listing for it, and reads a community's offer
(`room-names:`) as the same kind of hint. The pane groups cards by it and lists
records from it straight away, always with *Change*. A wrong hint costs one
refused listing and grants nothing: every request still goes through the agent.
What breaks it: treating the hint as authoritative (hiding *Change*, or
refusing a room whose hint is stale), or writing one for a host that did not
answer.

**A community's own rooms are shown by name.** A room the community owns has
a label its administrators gave it, and the community's offer to the member
carries it (`vtc/rooms/memberships/list/0.2`, built unsigned and completed by
the VTA as the member with `rooms/keys/act/0.10`, sent to the community's
`TrustTaskHTTPS` unchanged — `@openvtc/pnm-core/rooms`'s
`communityRoomMemberships`).
`list` and `choose` read it for the members the shares (or the share prompt)
act as, at most once a minute per member, and only at the community whose
portal the page is. The record lists a room for as long as the community keeps
it, accepted or not; a name is still **remembered** under `room-names:<vtaDid>|<hostDid>` in
`chrome.storage.local`; a fresh reading replaces it, so a rename shows once the
room is offered again. Any failure means no name, never an error: the page
shows the room's DID. `RoomPageGates.displayNames` is the one place a name
is looked up, and it lays the room's own **profile** over the offer label.

**A room's own profile wins** (trust-tasks-tf #807). A room's name, description,
tags and emoji are sealed inside the room, at a location only a key holder can
compute, so the wallet asks the member's VTA (`rooms/keys/profile/read/0.1`,
`@openvtc/pnm-core/rooms`'s `roomsKeysProfileRead`), which reads, opens and
judges it as the member. Read it through `roomProfileView` and nothing else: it
keeps the text inert (control and bidi characters stripped, bounded) and turns
the VTA's `rejected` list into the one fact a member is owed — somebody without
the standing to (`noAuthority`, `timing`, `revoked`) tried to rename the room —
said in words beside `stale`. A profile is **held in memory for the view**
(`RoomPageGates.profiles`, at most one reading a minute per room and member)
and never written to `chrome.storage`; it is the room's content, unlike an
offer label. Display order everywhere: the member's own label (#806) > the
profile name > the community's offer label > the DID. The console reads
profiles for rooms whose community it knows (`rememberedRoomHosts`) and, for any
row, once its host is named under the row (`RoomProfileAt`). A VTA without the
task leaves everything as it was.

**A private room is never shared with a portal.** Its host is not to learn
which member acts, and the portal is the host's own page and knows who is
signed in.

**Reads ride the share; every write is confirmed**, in a window naming the
room, the persona that will sign and what will be written (title and excerpt,
or file name and size), with no "remember" — except the bounded, revocable
reaction grant (≤30 min, one room, reactions only) and the session grant (one
room, one open page document, messages and reactions only, 30 min idle / 8 h
cap, rate-limited, revocable, shown by the LIVE badge). A file's bytes reach the page only
after the whole file verified against its author's digest: the background holds
the offscreen document's provisional pieces and releases them on `got`, and
drops them on anything else.

**What breaks it:** taking `hostDid`'s portal from anything but its verified
DID document, or comparing origins loosely; letting a page name a room's host
for a room it was not shared; passing a VTA or host reply to the page as is
(views are built member by member); a share prompt that the page can
pre-approve, or a write with a "remember" box (the reaction grant is the one
exception, and widening it — beyond reactions, beyond one room, beyond 30
minutes, or renewing it without a fresh confirm's box — breaks it too; so does
widening the session grant to notes, files or any other write, letting it
outlive the one document holding the room open (storing it, keying it by tab
alone, keeping it past the port), lifting its idle limit, cap or rate limit,
removing the LIVE badge or tooltip, or renewing it without a fresh confirm's
box); posting a provisional download
byte; offering a room as the community's own DID, or as any identity the
member does not use at that community; sending a room request for a page or a
console row without naming its member (the VTA refuses, and it must); keying a
row or a tick by room alone; or adding a `rooms/*` URI to `provider.js`,
`content.js` or `background.js` — CI fails the build on the last.

## A community's offers of its rooms: accepted from the wallet, as the member

A community that owns a room offers its members admission
(`vtc/rooms/community/members/add`). The wallet lists and accepts those offers
the way `pnm rooms offers list|accept` does (VTI
`vta-cli-common::commands::rooms`), so a member never needs the CLI: from the
console's Data rooms page (**Communities**: `rooms-offers.tsx`'s
`useRoomOffers` reads and accepts, `rooms-communities.tsx` draws each community
as one lane — offered → held → shared with its portal, joined by
`community-lanes.ts`, with a gap drawn as its state, e.g. accepted but the keys
not arrived) and
from the community's own portal (`window.vtaWallet.rooms.{offers,acceptOffer}`).

**Who is asked, and as whom, comes from the wallet's own sign-in record.** Each
`didSelfIssued` vault entry names an identity (`principalDid`) and the
community it signs in to (`targets[].did`); `offerSources`
(`room-offers-policy.ts`) turns those into (community, member) pairs, and only
those are asked — **never the community's own DID**, which an administrator's
agent also holds. The offscreen document re-reads the pairs beside the keys
rather than trusting the caller. The community's endpoint is its DID document's
`TrustTaskHTTPS` (`roomHostEndpoint`), never guessed, and nothing is read from a
community the member has not let the wallet reach (the console's *Allow* button
asks in the click). One community's offers to one identity are read at most
once a minute (`OFFERS_LIST_INTERVAL_MS`); the console polls every five minutes
while open.

**What the console and the portal list is the community's record, not the
wallet's.** The member reaches these rooms from the portal, `pnm` and OpenVTC
too, so each row is a room from `vtc/rooms/memberships/list` (offered, admitted
or removed, for as long as the community keeps it) read beside the VTA's custody
(`roomsKeysList`, for that member), and its `state` is the standing every
surface derives from those two (`roomStanding`): `offered`, `joined`,
`unfinished` (accepted somewhere and not held — accepting again finishes it),
`needsReadmission` (too late to finish: an administrator re-admits),
`suspended` (the community closed the room to every member — archived with no
access, or scheduled for removal) or `removed`. Beside it each view carries the
room's own state as the record gives it — `roomState`, `roomAccess`, `purgeAt`,
`suspendedAt` — spelled as the community's member portal reads them
(`PageOffer` / `PageRoom` in vtc-service's `wallet-rooms.ts`), so the portal
says read-only, closed for now, or going away. The wallet keeps no record of an
accept of its own, so a room accepted in OpenVTC shows joined here, and one
interrupted here is finished there (`vtc/rooms/memberships/list/0.2`, *One
record, every surface*).

**Renewals are collected as the rooms are read.** A community renews an
admission — and restores every suspended member when a room it archived with no
access reopens — by listing a renewal beside the member's offers
(`vtc/rooms/offers/list/0.4` `renewals`). Whenever the offscreen listing finds
the member in one of the community's rooms, it stores each renewal's membership
and authority in the member's VTA **in place of** the ones they renew
(`collectRoomRenewals`, `vault/credentials/{query,get,receive}`), as `pnm rooms
offers renew` does by hand. A credential the vault already holds is not sent
again, two held of one kind are never guessed between, and a failure never
fails the listing: the next read tries again.

**Every request is the member's, completed by the VTA.** The lists and the
acceptance are built unsigned and completed as the member with
`rooms/keys/act/0.10` (the version that admits the community's types; a VTA
without it gets "must be updated"), then sent to the community unchanged over
HTTPS; `roomsKeysAct` refuses an answer made as anyone else. On a sealed tier
the **VTA gives the KeyPackage** (`rooms/keys/key-package/0.2`) — act completes
an acceptance only with one it minted — and joins from the Welcome
(`rooms/keys/welcome`). The offer's membership and authority credentials go
into the VTA's vault first (`vault/credentials/receive`). All of it is
`@openvtc/pnm-core/rooms`'s `acceptCommunityRoomOffer`, run in the offscreen
document (`room-offers-offscreen.ts`); the background (`room-offers-background.ts`)
names no rooms task.

**A lost answer is retried with the same KeyPackage — from any surface.** The
community answers a repeat carrying the same KeyPackage with the same Welcome,
and one carrying a different KeyPackage with `alreadyAccepted` — after which
only an administrator can help. The VTA, not the wallet, keeps the KeyPackage:
`key-package/0.2` returns the one it holds for the room, member and invitation
(`alreadyMinted`), so every attempt — here after a timeout, or in `pnm` or
OpenVTC — sends that one, and an `alreadyJoined` from `rooms/keys/welcome` is
joined. A row standing `unfinished` shows *Finish accepting*.

**Accepting is the member's decision, in the wallet's window.** Console or
portal, `RoomOffers.accept` raises `confirm.html?kind=room` with an `offer`
view (`room-offer-consent.tsx`) naming the community, the room (its label,
marked as the community's), the identity it joins as and what accepting does.
There is no "remember". The portal sees views only (`PageOfferView`: never an
offer's credentials, a KeyPackage or a Welcome), only for the community whose
`SignInPortal` it is, and only for identities the wallet uses there; a page
cannot have the wallet sign or request a `vtc/rooms/offers/*` task
(`page-task-policy.ts`). Errors carry the core's stable code
(`RoomOfferError.code`), and a capability refusal prints the
`pnm acl update <wallet DID> --capabilities-all` that restores it.

**The badge counts offers below approvals.** An approval holds up an operation,
so it keeps the badge (red); with none waiting the badge shows the last
listing's open offers for the active agent (blue).

**What breaks it:** minting a KeyPackage anywhere but the member's VTA, or
asking for one with `key-package/0.1` (which replaces the one held); keeping a
record of the member's rooms or of an accept in progress in the wallet, which
another surface cannot see; asking as the community's DID, or as an identity the sign-in record does
not name; passing an offer's credentials to the console or a page; accepting
without the window; or importing `@openvtc/pnm-core/rooms` into the background.

## The Mediator Lens: the relay, seen from inside

`manager/panes/mediator.tsx` asks the **mediator**, not the agent. An Affinidi
mediator serves its own operations surface — `messaging/*`: statistics, every
account's queues, one account's messages, a live traffic monitor — as Trust
Tasks addressed to **its own DID**, and the wallet already holds an
authenticated session with it for each agent's inbox. The lens runs those tasks
over that session, as that agent's holder. No new socket, no second CORS
allowance, and no key export — the terminal equivalent (`pnm messaging
console`) has to export the DID's secrets with `keys/export-secret` to do the
same. `@openvtc/pnm-core/mediator` is the client, subpath-only like `admin` and
`rooms`.

**The channel is an ordinary `DidcommVtaTransport` whose "VTA" is the
mediator**, built with no `mediator` option so there is no forward wrap: the
authcrypt goes to the relay that terminates it. Everything else is inherited —
the holder signs (SPEC §7.2 item 7a), the reply's proof is verified against the
mediator's DID, and a refusal comes back typed. A mediator refuses with a DIDComm
**problem report** threaded by `pthid` rather than a `trust-task-error`;
`problemReportError` puts its descriptor (`authorization.admin_required`,
`message.trust_task.proof_required`) in `details.code`, where `relayFailure`
already reads a Trust-Task code (R3.7).

**Three kinds of frame come back from the mediator on the inbox socket, and
0.10 of `vti-didcomm-js` got all three wrong** — which is why **`^0.11.0` is the
third correctness floor on that dependency**, beside `^0.6.2` and `^0.10.0`:

- a **task reply** is *stored* in the caller's receive queue as well as pushed
  live (the Rust SDK deletes it on receipt). 0.10 never acked a frame from the
  mediator, so every reply stayed in the queue that carries consent requests,
  and replayed into `onInboundMessage` on every reconnect. Measured against a
  real mediator: seven replies left queued after one screen.
- a **refusal** is a problem report threaded by `pthid`, which 0.10's `waitFor`
  never matched — an 8-second hang reported as a timeout, instead of the code in
  14 ms.
- a **monitor batch** is live-only and unthreaded. 0.10 handed it to
  `onMessage`, whose handler persists before acking (R1.6) — an IndexedDB write
  and delete per second for telemetry the mediator never stored.

0.11 acks threaded envelope replies (`isStoredMediatorReply`), matches a problem
report by `pthid` (`threadOf`), and delivers mediator-originated frames to
`onMediatorMessage`, which core exposes as `MediatorConnection.onMediatorFrame`.
**Those frames never reach `onInbound`**, and that is safe for exactly one
reason: they are never acked, so there is no queued copy for persist-before-ack
to protect. A frame from any *other* sender still goes the R1.6 path.

**Standing is the mediator's decision, from its own record.** `standingOf` reads
`accountType` off `account/get`'s reply and decides only what the pane *offers*;
the mediator authorises every task. Mediator-wide views are offered to `admin`
and `rootAdmin`; a `standard` account sees its own queues and is told what
promoting it would take. The account is the per-agent holder `did:key`, so
admin standing belongs to one (relay, agent) pair — how `settings.inboxes` and
the warm pool are keyed.

**A grant is `pnm messaging grant <holder> --role admin --mediator <relay>`**,
printed by `mediatorGrantCommand` (`grant-command.ts`) for a `standard`
account — the holder, never the agent, and never `rootAdmin`. Before
affinidi-messaging-mediator 0.29.2 (tdk-rs #888) a socket kept the role it
authenticated with until its token expired (≤ 15 minutes), so a fresh grant
was refused on the wallet's existing inbox socket — and, worse, a demotion or
block did not reach a live socket either. Nothing in the wallet works around
that; the mediator was fixed.

**Clicking a DID opens that DID's mail**, not the relay. `MailDid`
(`manager/mail-did.tsx`) is the console's `Did` with an `href` to
`#mediator?did=…`; the lens resolves the DID's mediator, picks a relay the
wallet already uses there, and draws that one account — its queues, who is
waiting on it, what it sent that was not collected, its live traffic — through
`account/get` / `queue/status` on its **hash**. Account rows in the lens's own
tables link the same way by hash (`?account=…`, validated as 64 hex). Another
account's mail needs `admin` at that relay; a standard account is shown the
grant instead of being sent requests that would be refused. Clearing a queue is
offered only on the wallet's own account — never behind a DID someone clicked.
A DID in the DIDs list stays a button (it opens the DID's detail, which links
here), and DIDs in a destructive preview stay plain text.

**The release comes from `readyz`, which a browser could not read** before
affinidi-messaging-mediator 0.29.3 (tdk-rs #889: the health routes sat outside
the CORS layer). An unreadable release is a quiet "release not shown", never a
warning — the lens does not need it, and a mediator that cannot serve a task
refuses it with a code.

**The lens only looks through a session the wallet already holds.**
`mayOperateMediator` (`mediator-standing.ts`) admits an agent's inbox or a relay
already in the warm pool for that agent, and nothing else — authenticating to a
mediator can create an account there, so a console that could name any relay
could establish this holder anywhere. "Where does this DID's mail go?" resolves
a DID's `DIDCommMessaging` service and says so honestly when the wallet has no
standing at the answer.

**An allow-list sits on top of the mediator's authorisation**
(`LENS_TASK_TYPES`, enforced in the offscreen document). Absent on purpose:
`config/patch` and `config/reload` (they change a running mediator and need
`rootAdmin`, which this design never grants a browser-held key — the pane shows
config read-only), and `message/get` (the wallet can decrypt only its own mail,
which already arrives through the inbox). The monitor is not on it either: its
lease is owned by the offscreen document per console **Port**
(`MEDIATOR_MONITOR_PORT`), 60 s, renewed while the port is attached and released
when it disconnects — the mediator allows three subscriptions per account, and a
closed tab must not hold one past a lease.

**One version floor, `MEDIATOR_VERSION_FLOOR` = 0.48.0**, read from `readyz`
— not the TDK console's gate per member. It is the first release that both
serves `messaging/account/{get,list,update}/0.2` (RFC 3339 activity times) and
pushes `messaging/monitor/event/0.2` (`occurredAt`); below it the account tasks
are refused and a monitor batch fails `monitorBatchOf`'s exact type match and is
dropped without a word.

**A fourth CI guard, with two permitted files.** The mediator's operations URIs
are banned from `dist/` except `manager.js` (composes) and the offscreen entry
chunk (signs, holds the allow-list, owns the lease). The background forwards the
lens op opaquely and names no task. A presence check asserts both still carry
what they are the exception for. `page-task-policy.ts` refuses the whole
`messaging/` prefix — the monitor is a live feed of whom the holder talks to.

**What breaks it:** relaxing the `vti-didcomm-js` floor below 0.11; routing
mediator frames through `onInbound`; acking every mediator frame (the status
ping-pong) or none; letting the console name a relay the wallet does not already
use; adding `config/patch` to the allow-list; a monitor lease not tied to a
port; or the console composing a task the offscreen document then signs without
the allow-list check. `tests/mediator-lens.test.mts`,
`tests/mediator-pane.render.test.mts`, `packages/core/tests/mediator.ops.mjs`
and `vti-didcomm-js`'s mediator-transport tests pin these.

## Key material never reaches a browser, and that is enforced

`vta/seeds/*` — `list`, `rotate`, `export-mnemonic` — is the one task family
this extension refuses outright. `export-mnemonic` returns a BIP-39 mnemonic:
the seed every derived key in the agent comes from, and the one secret whose
disclosure loses everything at once. `list` and `rotate` are the rest of that
family's surface.

**A second CI guard bans all three from anywhere in `dist/`, with no
exception.** That is the difference from the admin guard above, and the
difference is the point: `admin/*` is *authority*, which the console is meant to
hold, so that guard names `manager.js` as its one permitted file. These return
*material*, and no browser context should be able to ask for them — not the
console, not the wallet, nowhere.

**Why a guard rather than simply not building it.** Not building a seeds pane is
indistinguishable from not having got round to one. Someone reasonable adds it
next year, nothing objects, and the refusal was never recorded anywhere a person
would look. The guard is what makes the decision legible.

**Verified non-vacuous — and the way it is verified matters.** A seeds URI
merely *present* in console source is not enough: Rollup tree-shakes an
unreferenced export, the string never reaches `dist/`, and the guard correctly
stays silent. That is the guard being right, not weak — it asserts what
*ships* — but it means a probe that adds an unused `export const` proves
nothing and reads like a hole. To re-verify, put the URI somewhere the console
actually renders (a nav `label`, say), rebuild, and watch `manager.js` trip it.

`packages/core` has no seeds module and must not gain one. The guard catches
that too — a core function would be bundled into `manager.js` and grep would
find it there.

**`vault/release/0.1` is deliberately not on the list.** It releases a secret to
a site the human has just approved, which is the wallet's entire job. The line
is not "touches a secret"; it is "hands over material the holder cannot revoke,
to a surface that cannot contain it".

**What breaks it:** adding a seeds client to `packages/core`; relaxing the guard
to allow `manager.js` "for symmetry" with the admin one; or reading this as
advice rather than a refusal.

### One piece of material does reach the browser: a room file's key, offscreen only

`rooms/keys/file-key/0.1` returns the key to **one** room file. It is material
by the test above — the holder cannot revoke it, and a leaked one opens that
file's ciphertext for as long as the ciphertext exists — but unlike a seed a
browser genuinely needs it: a member opening a file has to decrypt it
somewhere, and the bytes must not pass through the VTA. So this one is let in,
and kept to exactly one context:

- **Only the offscreen document asks for it.** `room-files-offscreen.ts` is the
  only importer of `@openvtc/pnm-core/rooms/files` (the subpath exists so the
  URI has somewhere to live that the console does not import), and only
  `offscreen.ts` imports that module. The key is fetched, handed to
  `@openvtc/vti-rooms-wasm`'s `FileSealer` / `FileOpener`, and dropped — never
  stored, logged, returned or posted.
- **The console sends intents and bytes, and gets progress and verified
  plaintext** over `ROOM_FILES_PORT`. Never a key, a presentation or a host's
  reply. `manager/room-files.ts` holds a download's pieces out of a pane's
  reach and turns them into a `Blob` only once the offscreen document reports
  the file verified against its author's digest; on anything else they are
  dropped.
- **Nothing but the two ends may touch that port.** `chrome.runtime.connect`
  from the console reaches every extension context, the service worker
  included, and **`port.disconnect()` from any one receiver closes the whole
  channel** — the console hears it at once, the offscreen document is never
  told and carries on for nobody. The worker used to "let it go at once", and
  every console download failed 1–2 ms in with "the wallet's background
  document closed before the transfer finished". A receiver that merely goes
  away only drops itself, so the worker ignores the port; the console's stall
  timeout (`TRANSFER_STALL_MS`) covers an offscreen document dying mid-way,
  which the worker's held end would otherwise hide. `room-files.test.mts`
  fails if `background.ts` singles the port out again.
- **A CI guard bans the URI from every bundle but the offscreen entry chunk** —
  `manager.js` included, which makes it the one material guard whose permitted
  file is not the console — and asserts it is still present there.

Why offscreen and not the console: the console is an extension page a person
uses, and the offscreen document is the one context the extension owns that is
not a page. Bounding the key to it bounds a compromise of any page — the
console's included — to the plaintext that page was shown while it lasted
(`data-rooms-files.md` §4.1). The page-facing half (P7b: a portal page asking
for a file, per-room consent, streaming to it) waits for the member portal
(P8); until then `page-task-policy.ts`'s "a page is not a member" stands.

**What breaks it:** importing `@openvtc/pnm-core/rooms/files` from a console
pane "just for a type" (the import brings the URI, and the guard trips — import
types from `@openvtc/pnm-core/rooms` instead); returning the key, or anything
derived from it, over the port; letting a pane read pieces before `got`; or
widening the guard's exception to `manager.js`.

## DIDs are listed method-neutrally

"Which DIDs does this agent hold" has one answer whatever the method, and it is
asked once: `vta/dids/list/0.1` (`didsList`, core `vta/dids.ts`), with
`vta/dids/get/0.1` and `vta/dids/methods/list/0.1` beside it. Each identity is
a `DidSummary` — did:webvh, did:scid, did:webs and the did:key identities the
agent minted alike — with what only its method has under `methodDetails`. The
per-method lists (`vta/webvh/dids/list`, `vta/webs/dids/list`) are retired.

This replaced every surface asking `vta/webvh/dids/list`, which is correct for
the question it answers and wrong for the one being asked: against an agent
whose identities were all did:webs, the vault's persona picker, the console's
DIDs pane and `pnm did-mgmt dids list` each reported none. A per-method list
would have needed every caller to learn every method; this one does not.

`signingKeyId` on a summary is the **agent's** key id, which is what a
did-self-issued entry names. Prefer it to resolving the document: for a
did:webs a verification-method id is not the agent's key id. What an identity
*does* — create, update, rotate, its log or KEL, delete — stays with its
method's own tasks; the console drives the webvh family's and shows the rest.

**What breaks it:** asking a per-method family a "which DIDs" question again;
treating a missing `methodDetails` member as an error rather than a method this
build predates; or reading `contextId` as always present (a did:key in no
context has none).

## Advertisement is not availability

A VTA's DID document says what it *offers*. `buildVtaSession` skips a channel
whose mediator it cannot reach and falls through to the next, so a wallet
routinely advertises TSP, DIDComm and REST while every byte goes over REST.
The UI used to derive "Transport in use" from the stored connection alone and
therefore named transports that had never carried a byte — worse than saying
nothing, because it stops anyone asking the question.

`activeTransport` (`transports.ts`) now takes a `TransportHealth`, recorded by
`buildVtaSession` at the two places it decides — and only there, because that
is the only code that knows. Three states, and the third is load-bearing:
`up` needs positive evidence (for TSP/DIDComm a completed mediator handshake
and an open socket), `down` is a skip, and REST records **`unknown`** because
a `RestChannel` is built from a URL without contacting anything. Marking a
constructed REST channel `up` would reintroduce the same overconfidence one
layer down. `unknown` is not a failure and never removes REST from selection.

**What breaks it:** computing the status from `TransportSources` alone again;
recording `up` on construction rather than on evidence; or adding a fourth
transport without recording its outcome, which reads as "not observed" and
silently restores the advertisement-only answer for that channel.

## Every agent gets its own inbox, because nothing publishes one

A v4 holder is a **`did:key` the VTA mints** (`store/holder-identity.ts`), and
`did:key` has no service endpoint. The wallet publishes its relay to nobody —
`device/set-wake`'s `suggestedTriggers` is advisory and never carries it. So
**there is no discovery path**: an executor with something for this wallet can
only hand it to a mediator it already knows, its own, and the wallet hears it
only if it happens to be listening there.

An inbox is therefore not one address the wallet owns. It is "wherever *that*
agent's relay is", once per onboarded agent — `settings.inboxes` is
`Record<vtaDid, { did, source }>`. It was a single wallet-wide `mediatorDid`,
which meant whichever agent that value named was reachable and **every other
agent's consent requests were lost without a trace**. The approver inbox is the
same map, which is the sharper version: that session carries
`task-consent/request`, so a wrong relay is a gated action that never got its
human check (R7.2).

**Sessions are keyed on the (agent, relay) PAIR**, not on a relay DID.
`reconcileInbound` opens one per pair, and `isInbox`, the close-extras sweep
and the transport-health snapshot all match that way, because with one relay
per agent the same mediator can be one agent's inbox and another's outbound
hop. A single-DID comparison mislabels sessions and closes the wrong ones.

**`source` is provenance, and it is load-bearing.** `agent` follows that
agent's DID document (`followAgentInbox`, on `onStartup`/`onInstalled` — not
per worker spin-up); `operator` is pinned and never moved. It exists because
`setSettings` used to merge the *defaulted* settings and write them back, so
the old hardcoded relay became a **stored** value indistinguishable by content
from a deliberate choice — and the migration meant to rescue those wallets
declined to touch them. `setSettings` now merges onto the stored record; that
class of bug was never mediator-specific.

**Two orderings that look arbitrary and are not.** `setInbox`/`forgetInbox`
own the read-modify-write of the map — handing `setSettings` a whole `inboxes`
object drops every agent absent from the caller's copy, whose symptom is
exactly the silent loss this map exists to end. And an entry is forgotten
*inside* `reconcileInbound`, right after that session closes: deleting it where
the operator forgets the agent runs **before** the reconcile, leaving the
session unrecognisable as an inbox and so open forever.

**What breaks it:** a wallet-wide inbox lookup (a string where the map belongs);
comparing a bare relay DID instead of the pair; writing `inboxes` through
`setSettings`; forgetting an entry outside the reconcile; or reintroducing a
default relay — `tests/wallet-inbox.test.mts` fails on any DID literal with a
real identifier body anywhere in `src/`, which is what a default becomes.

## A CORS refusal is unreadable, so it is inferred

Chrome hands JavaScript a bare `TypeError: Failed to fetch` for a CORS
refusal, a dead host and a DNS failure alike; the actual reason ("No
`Access-Control-Allow-Origin` header is present") goes to the devtools console
and nowhere an extension can read. It cannot be recovered from the exception —
don't try. `transport-diagnosis.ts` infers it from one bit instead: a request
that fails at the network layer against a host that answers an opaque
(`mode: "no-cors"`) probe a moment later was refused by policy, not by the
network. Discrimination is structural — `TypeError`, `DOMException.name ===
"TimeoutError"` — never message text (R3.7).

This matters because **the mediator's auth handshake is CORS-governed even
though its WebSocket is not**. `authenticateToMediator` POSTs to
`{authEndpoint}/challenge` before any socket exists, so a mediator whose
`[security] cors_allow_origin` omits this extension's origin takes out TSP and
DIDComm together — they share that handshake — leaving REST carrying
everything and **the inbox dark**. A host permission is deliberately not
requested for it: the mediator applies the same origin policy to the WebSocket
upgrade server-side, where no browser permission reaches, so the fix is the
mediator's config and the wallet must say so rather than imply it can fix it
locally.

The self-test (`runDiagnostics` in `offscreen.ts`, surfaced by
`diagnostics-panel.tsx`) exists because **`curl` cannot reproduce this**: a
terminal sends no `Origin` header, so the endpoint answers perfectly and the
operator concludes nothing is wrong. The wallet is the only place the question
can be asked truthfully. Its checks are read-only, and its `checkCorsReachable`
must keep using a plain `GET` against the *same* endpoint that fails — no
custom headers, so no preflight, and any status is a pass because reading a
status at all proves the origin was allowed. Swapping it for a health endpoint
would test a different policy than the one that breaks.

## A portal page votes through the wallet, and never sees a choice

`window.vtaWallet.elections.{list, show, takeTicket, takeTickets, vote}` is how a community's
member portal lets a member take part in its elections (VTI-VOT-001 – 100). The
portal is the community's own code and knows who is signed in, and the
community is never trusted to learn how anyone voted or to link a ticket to a
cast. So the page **never sees a choice**: the ballot is filled in the wallet's
own window (`election-consent.tsx`, `kind=election`), the member's VTA builds and
signs the cast under a key made for that cast alone (`vta/pcs/vote`,
`vote-encrypted`), and the wallet posts it to the ballot box's HTTPS door after a
random pause of up to 20 s — never through the community. `vote` answers the
page the same whether the member cast, cancelled or failed (`{ ticketTaken }`
only); the outcome is shown in the wallet's window. Gates are
`elections-page.ts` (`ElectionsPageGates`, the git channel's four), work is
`elections-page-offscreen.ts`, the VTA tasks and ballot rules
`@openvtc/pnm-core/vtc` `elections.ts`; reference client `pnm elections`.

**Ticket and vote apart in time.** `vote` with no ticket held takes one and
stops; a ballot opened within an hour of this wallet taking the ticket warns
(`TICKET_TO_VOTE_GAP_MS`, a time in `chrome.storage.local`, never a choice).
`requestTask` refuses `vta/pcs/` and `vtc/elections/` (`page-task-policy.ts`).

**Several tickets, one decision.** `takeTickets({ hostDid, electionIds })`
(1–50 ids; a community board's ideas, VTI-BRD-034) reads each election as
`takeTicket` does — never presenting a membership just to read one, so an
election shown only to a party's members is `unavailable` and taken alone — and
asks once, in one `kind: "tickets"` window listing every election with what each
claim presents. Then each ticket is still its own `takeTicket` to the community,
a random `TICKET_SPACING_MS` pause apart (CSPRNG, `defaultTicketSpacingMs`), and
one refusal does not stop the rest. The page gets one outcome per election
(`taken`, `held`, `unavailable`, `notEligible`, `failed`) — nothing `list` would
not tell it. Don't collapse the requests into one, or drop the pause: either
hands the community one request that ties the elections together in time.

**One ballot window, from permission to receipt.** A ballot box the wallet may
not reach yet is not a refusal: the ballot window opens with `needsReach` and
asks first, its Allow button calling `requestOriginPermission` as the click's
first statement; the gates check `canReach` again before anything is sent.
After *Cast my vote* the window sends its decision with `keepOpen`
(`consent-result.ts` — it stays only once the background took the decision)
and shows the cast as the gates drive it: offscreen `castPrepare` (fresh
`show`, `ballotRefusal`, the VTA's `pcsCast`) → `castPost` (the pause the gates
chose with `castDelayMs`, capped, then `postCast`) → `castKeep`
(`pcsVoterReceipt`), each step reported as a `CastProgress` in
`chrome.storage.session` under `ELECTION_PROGRESS_PREFIX + consentId`, which
the window follows with `storage.onChanged`. Closing the window early never
stops the cast; a failure it can no longer show opens a `kind: "cast"` window.
A vote the ballot box counted is remembered in `chrome.storage.local`
(`election-vote:` + `ticketKey`: when, outcome, board entry — never a choice),
and the next ballot window opens on "You voted…", offering a change only where
`revote` is `replace` and voting is open. The page is told none of this.

**A membership credential is presented only after the member chose to**
(credential rolls, VTI-VOT-015 – 018, 025, 090). Under `roll.rule: credential`
the ticket claim carries a presentation of the member's membership credential
issued by exactly `roll.memberOf`: the gates check the member holds one
(offscreen `membership`), the ticket window says what claiming shows the
community (`presents`, `rollCredentialWarning`), and the offscreen work refuses a
credential roll whose `memberOf` is not the `presentFor` the member approved. An
election put to a **member party**'s members is in nobody's list but its
managers' and the party's, so a page opens it by id with `memberOf` (from a
link, or from a held notification — below): the wallet reads it
without presenting first, and only on `electionUnknown` asks in a `disclose`
window, then reads again presenting (`readAs`). That choice is remembered per
election (`election-disclosed:` + `ticketKey`, the party's DID only) so later
reads and the cast's fresh read present without asking. The credential is
picked in the offscreen document from `vault/credentials/query`
(`membershipCredentialFor`); its handle never leaves it. An `indeterminate`
answer (an issuer's DID document or status list the community could not read)
is resent as the same document by `postCommunityTask`, the one resender of
community documents, with backoff — never by a second loop above it.

**What breaks it:** returning a ballot, a cast, a receipt or "voted" to the page
(the remembered vote included); storing a choice; presenting a membership the
member was not first told of, or one issued by any DID but the roll's own;
rendering a ballot in a page; sending a cast or a ballot to the community's
endpoint; signing a cast with any key but the one the VTA made for it.

## Notifications: held at the agent, read by the wallet, opened only by the member

A notification (VTI-NTF-001 – 074, kinds in the spec's Appendix G) is an
originator's signed statement that a thing exists — an election, say — with
where it is held (`subject.heldBy`), its id there, the task that opens it and
the audience it concerns. It confers nothing and is no evidence of
eligibility (VTI-NTF-004). The member's VTA holds what it accepts in the
context of the DID it was addressed to; the wallet reads them with
`@openvtc/pnm-core/notifications` (`vta/notifications/{list,show,dismiss}/0.1`).
Reading, listing and dismissing tell nobody anything (VTI-NTF-053).

**Two views, one source.** The console's *Notifications* pane
(`panes/notifications.tsx`) lists every context's (or the selected one's),
shows an unknown kind as existing and nothing more (VTI-NTF-012), shows the
delivering document as received, and dismisses. A portal's
`elections.list` answers `{ elections, notified }`: the community's list
**and** the election notifications held in the member's context for that
community, the second only as notified — id, audience, period, status
(VTI-NTF-063). When the community answers `electionUnknown` and the page named
no `memberOf`, the gates take it from a held, unwithdrawn notification for
that election; the `disclose` window still asks before anything is presented.

**Opening from the console names only the record.** *Open the election* sends
`RUNTIME_NOTIFIED_ELECTION` `{ contextId, recordId, present? }` (extension
pages only). `ElectionsPageGates.openNotified` re-reads the record from the VTA
(`notifiedTarget`), reads the election from `heldBy` as the record's
`addressee` in its context (`notifiedShow`), and only on `electionUnknown`
returns `needsPresent` — the console tells the member what presenting shows
and sends `present: true` only from their click. The choice is remembered as a
page's is (`election-disclosed:`). A withdrawn notification is not opened.
Tickets and ballots stay the portal's flow.

**Deposit has nowhere to happen in this wallet — and that is a finding, not a
gap to paper over.** VTI-NTF-054 has a client that holds a *persona* DID's
mediator socket hand each `notifications/notify` / `relay` it receives to the
VTA exactly as received (`notificationsDeposit`, in core for a client that
does). This wallet holds no such socket: its sessions are the holder's
`did:key` (no service, so nothing can be addressed to it, VTI-NTF-020), the
approver and the onboarding ephemeral; a persona's keys, keyAgreement
included, live only at the VTA, so the wallet could neither authenticate to
the mediator as one nor open what is sealed to it. A persona minted with
`addMediatorService` (the join flow) advertises the VTA's mediator, where no
party collects it today. Do not "fix" this with a REST path or by having the
VTA decrypt for the wallet; the resolution belongs to the VTA (it holding its
personas' sockets is a direct delivery, VTI-NTF-050) and is recorded as an
open point against VTI.

**What breaks it:** opening an election (or contacting `heldBy` or the
originator) because a notification arrived; showing a notified election as
anything but notified before it is opened; taking the community, election or
member for `openNotified` from the console rather than the held record;
presenting a membership without the member's click; letting a page drive
`vta/notifications/*` (`page-task-policy.ts` refuses the prefix); or
re-serialising a document before depositing it.

**A portal sees the events programme's notifications as references only.**
`window.vtaWallet.notifications.{list, answer}` (`notifications-page.ts`,
`notifications-page-offscreen.ts`) hands a community's portal the notifications
the member's agent holds of the kinds `event`, `bookingHost`, `schedulingPoll`,
`eventFeedback` and `eventSpeaker` (VTI-NTF-064 – 077) — only those whose thing
that community holds, addressed to the identity the member signs in with there,
after the same portal and identity gates as the directory. A page gets the
subject id, `openWith`, audience, period, status and whether `answer` takes it:
never the originator, the relayers or the delivering document, and nothing is
sent to anyone because of a list (VTI-NTF-053). `answer` is for an invitation
only the member's own key may answer — hosting a team booking page
(`hosts/{accept,leave}`) or speaking (`speakers/{accept,decline}`): the page
names a record, the kind and subject are read afresh from the agent, the person
decides in `confirm.html?kind=notification` (and types the name a speaker is
shown by, carried back as `answerText`), and the agent signs as the member's
vault entry before the wallet posts it. **What breaks it:** taking the kind,
subject or community from the page; letting a page supply the speaker's name;
listing another community's or another identity's notifications.

## The member's calendar: the agent's answer, shown as given (VTI-CAL-001 – 071)

The console's *Calendar* pane (`panes/calendar.tsx`, over
`@openvtc/pnm-core/calendar`) asks only the member's own agent: `vta/calendar/
list/0.4` for one view across communities (community events, events the member
hosts, invitations from people, action items, sessions), `settings/*` (whether
the agent reads a context's communities — off until chosen — default reminders,
quiet hours), `sync`, `alerts/*` (the member's own reminders for one event),
`busy/share` (busy times for a booking page), `feeds/*`, `receipts/list` and
`export`. Nothing is sent to a community from here. A `notified` entry has no
title and none is invented (VTI-CAL-020); whatever the agent did not answer
stays absent.

**A feed's address is a bearer secret** (VTI-CAL-051): `feeds/create` answers
it once, the pane shows it once (with copy, a QR code of its `webcal:` form, and
add-to-calendar links built by `feedLinks` in `calendar-words.ts` from the
`https` address alone), and it lives only in that component's state — never
stored, logged or put anywhere a later read could find it. `feeds/list` never
carries it. **What breaks it:** persisting the address (storage, a log line, a
URL hash), or building the links from anything but the address just answered.

**Find a time and the agenda.** The *Find a time* pane (`panes/findtime.tsx`,
over `@openvtc/pnm-core/findtime`) answers requests sent to the member
(`vta/findtime/invited/*` — reading one tells its host it was read; the
member's own answer wins for good, VTI-PEV-056), hosts requests (2 – 30 times,
1 – 64 contacts, who sees answers fixed at creation, close on a time → a draft
event that invites nobody) and sets whether the agent answers from the calendar,
per host (`vta/findtime/settings/*`) and per community's polls
(`vta/calendar/polls/settings/*`) — off until chosen. The Calendar pane's
*Agenda* (`vta/calendar/agenda/*`) is held only at the agent; on an anonymous
event a seat request is **answered as `document`, never sent by the agent**
(VTI-CAL-083) — the pane shows it for the member to send from a connection that
does not name them. **What breaks it:** sending that document from the agent's
or the wallet's named session, or treating a returned document as a reserved
seat.

**Events the member hosts, and invitations from people.** The *Events* pane
(`panes/hosted-events.tsx`, over `@openvtc/pnm-core/events`) drives
`vta/events/*` — drafts hosted as one of the member's identities, publish,
rename, cancel and delete (confirmed first), invitations sent and revoked, the
registrations — and `vta/events/invited/{list,show,respond}`: listing tells
nobody; reading or answering tells the host, and the agent answers as the
invited identifier, keeping the host's signed reply as a receipt. A withdrawal
is confirmed first. The event's registration questions are rendered exactly as
`invited/show` answered them and answered with `invited/respond`
(`manager/invited-answers.ts`: a `text` answer ≤ 500 characters, a `choice`
from its `choices`, a `boolean`, every `required` one answered — checked before
sending, the buttons held until it passes); a code of conduct is acknowledged
by its `sha256`. **What breaks it:** sending an answer to a question the agent
did not answer, or rewording one.

**Connected calendars** (`panes/calendar-connectors.tsx`, `manager/connectors.ts`,
over `@openvtc/pnm-core/calendar` `connectors.ts`; VTI-CAL-100 – 118). The
connection — grant, refresh token or app password, outbox — lives in the agent;
the console only starts it and relays. Google / Microsoft: `create` (or
`update` with `reauthorize`) answers an authorization URL and a `state`; the
console opens it one of two ways (`signInWays`, tried in order — Google:
loopback first; Microsoft: the sign-in window first — moving to the next only
when the agent refuses the redirect with `redirectInvalid` /
`providerUnavailable`, which it does before creating anything):
**loopback capture** (`loopbackCapture`) for an installed-app ("Desktop")
client such as OpenVTC's built-in Google client, which has no confidential
secret — redirect `http://127.0.0.1:<random port>/callback`
(RFC 8252 §7.3; Google still supports loopback for the Desktop client type),
opened in a tab the console creates. The path is fixed at `/callback`, the
same as `pnm`'s and the one the agent's docs configure: the agent admits a
loopback redirect only when it equals a configured `redirect_uris` entry but
for the port, so a per-flow path would be refused. What binds the code to
this flow is the one tab and the `state` check, not the path. It watches
**only that tab** (`chrome.tabs.onUpdated`, the `tabs` permission the manifest
already holds — no new permission; `webNavigation` would be one more), takes
the address when it starts with this flow's exact redirect, port included
(nothing listens there, so the page never loads), closes the tab, and gives
up on a tab the member closes or after
10 minutes (the agent's `state` lifetime); or **the sign-in window**,
`chrome.identity.launchWebAuthFlow` (the manifest's `identity` permission),
redirecting to `chrome.identity.getRedirectURL("connectors")` —
`https://<extension-id>.chromiumapp.org/connectors`, which needs an operator's
own Google *Web application* client (its secret is confidential, so it can't
ship built in) and which Microsoft's app lists as a platform. Either way the
console reads `code` / `error` from the redirect **only when it carries that `state`**
(`readProviderRedirect`), relays it to `authorize/complete`, and drops it. The
agent redeems the code with a PKCE verifier only it holds. CalDAV: the
app-specific password is sealed in the page to a fresh single-use wrapping key
(`keys/import-wrapping-key/0.1`) as `SealedPayloadV1::CalendarCredential`
naming the server and account (`@openvtc/pnm-core/provision`
`sealCalendarCredential` — the one bundle this wallet *produces*; byte fields
as CBOR integer arrays, as ciborium reads them, `PinnedOnly` producer) and sent
only sealed; the form clears it after every attempt. The agent never answers a
credential, a code or the provider account (VTI-CAL-106), so replacing a CalDAV
password asks for the server and account again. Microsoft's broad
`Calendars.ReadWrite` is stated before connecting (`MICROSOFT_PERMISSION_NOTICE`).
**What breaks it:** keeping the code, `state` or password anywhere (storage, a
log, a URL), relaying a redirect whose `state` differs, or sending the password
unsealed.

**Connect a calendar** (`panes/calendar-connect-wizard.tsx`, the wizard half of
`manager/connectors.ts`; VTI-CAL-119 – 126; the same choices and words as
`pnm calendar connect`) is the only way the Connected calendars panel starts a
connection. It asks the agent what it offers (`providers/list/0.2`) and shows
only what this console can complete (`whyUnavailable`, `waysIn` — the agent's
order, a device code always, an authorization code only through a redirect kind
this browser can catch); what is not offered is listed with why. Apple is CalDAV
at `https://caldav.icloud.com` with an app-specific password; Google signs in as
above, and when the agent has no app for it (and `icsBusy` is offered) it is
offered as **busy time only** — Google's "Secret address in iCal format" sealed
as `SealedPayloadV1::CalendarIcsAddress` (`sealCalendarIcsAddress`), plus a
busy-only feed Google can subscribe to (`panes/feed-address.tsx`, shared with
the Feeds panel). Microsoft takes a **device code** where the agent offers one
(`connectDeviceCode`): the code is shown large with Microsoft's address, never
kept — the agent polls Microsoft itself, and the console only re-reads the
connector every `checkAfterSeconds` (`awaitDeviceGrant`) until it leaves
`awaitingUser`; a refusal (`deviceOutcome`: a fault since the code was opened,
so a renewal refused on an active connector is not success) offers the sign-in
instead, and a device code the agent cannot give (`flowUnavailable`) falls back
to it. Defaults: write busy times, read busy time back from the main calendar;
an `icsBusy` connector writes nothing. The connector tasks are pinned at **0.3**
(`create`, `update`, `show`, `list`, `remove`) and `providers/list` at **0.2**;
`authorize/complete` has one version and answers 0.1's shape, so `grantAccess`
reads the connector back with `show/0.3`. **What breaks it:** offering a way the
agent did not list, showing or keeping a device code past its screen, or sending
an iCal address unsealed — it is a credential (VTI-CAL-124).

**One connection, many contexts** (VTI-CAL-127 – 131; `coverageOf`,
`addContextUse`, `stopContextUse`, `changeContextUse`, `setBusyCounts` in
`manager/connectors.ts`; `panes/context-uses.tsx`). A connection is set up once
and serves several contexts, each into a calendar of its own in the same account
(`coverage[]` — `write`, per-community `communities[]`, `calendarName`, default
`VTI — <context>`; the agent answers `calendars[] {contextId, name, state}`). So
the Connected calendars panel is **one list across every context** (`list` with
no context), rendered on the Calendar pane whatever context is selected; each
card shows its contexts, their calendars and states (`CALENDAR_STATE_WORDS`),
what each writes and whether busy time counts there (`busy.contextIds`; absent
means the own context only, VTI-CAL-113). The wizard's context picker offers
the contexts the console lists; before a second context goes into one account,
and in "Use in another context", pnm's `SHARED_ACCOUNT_NOTICE` is shown.
"Stop using in this context" confirms that the agent deletes that context's
calendar and its entries (VTI-CAL-129); the own context cannot be dropped —
the connection is removed instead.

**Connector help** (`@openvtc/pnm-core/calendar` `connector-help.ts`,
`panes/connector-help.tsx`; VTI-CAL-132). The texts are **pnm's, word for
word** (`vta-cli-common/src/commands/calendar_connector_help.rs`:
`operator_fix`, `user_fix`, `USER_*`, and `SHARED_ACCOUNT_NOTICE`), pinned by
`tests/calendar.connector-help.mjs`; two are adapted and say so in their docs
(`userFix` keeps the first sentence, without pnm's command line;
`USER_DEVICE_CODE` says console, not terminal). A provider or a way in not
offered (`reason`, `notOffered[]`) gets a (?) (`OfferHelp`) with why, what the
member can do instead, and the operator's exact fix with this extension's own
redirect filled in (`withExtensionId`, `chrome.runtime.id`), a Copy, and "Share
with your operator" (`shareWithOperator`). Every wizard step and setting has a
(?) (`HelpTip`: a real button with `aria-expanded` / `aria-controls`, Escape
closes). Microsoft's extension redirect is a *Mobile and desktop applications*
custom redirect URI — the app is a public client, so never SPA or Web.
**What breaks it:** rewording a mirrored text without pnm, or a fix showing
`<extension-id>` where the real id is known.

The *Notifications* pane knows the events programme's kinds (`event`,
`findTime`, `schedulingPoll`, `eventFeedback`, `bookingHost`, `eventSpeaker`)
and opens each only on the member's click, from what the notification states
(`notificationTarget`): a community's thing in that community's member portal,
found from its verified DID document's `SignInPortal`; a thing the member's
agent holds (a person's event, a request to find a time) in this console.

## A consent window reports its decision before it closes (VTI-40)

Every consent surface — site consent, task consent, the WebAuthn approver and
persona disclosure — is a `confirm.html` popup, and the background reads the
window's **removal** as a denial. The result message and `windows.onRemoved` are
two events Chrome does not order, so a popup that sent its result and closed in
the same tick could have an **Approve settled as a Deny**, silently (Keyring
VTI-40). Two halves hold it, layered on purpose:

- **The popup awaits the acknowledgement, then closes** (`consent-result.ts`),
  and the background answers `sendResponse` only **after** settling
  (`deliverConsentResult`). A popup following the protocol cannot be removed
  before its decision lands.
- **Close-means-deny waits `CLOSE_GRACE_MS`** (`consent-window.ts`), so a result
  already in flight still wins. A microtask or zero timeout is not enough — the
  result is a separate task on the worker's queue. The grace can only turn a
  would-be denial into the decision actually sent; nothing but a result carrying
  `approved: true` settles as approved.

**Every consent window is opened through `openConsentWindow`**, which also
settles as a denial when the window could not be opened.
`tests/consent-window-race.test.mts` fails on a `chrome.windows.create(` or
`chrome.windows.onRemoved` anywhere in `background.ts`.

**What breaks it:** closing the popup without awaiting the send; acknowledging
before settling, or not at all; denying on `onRemoved` without the grace; or a
consent surface that opens its own window — the disclosure prompt did, with no
`onRemoved` at all, and a closed one hung forever.

## Step-up approvers: one key per community, sealed, never named by a page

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
prompt `approverIdentity` raises in a wallet that has none. The VTA DTTE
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

**The approve-response is the one approval a page may have signed**, and only
the one carrying, unchanged, a statement `approveStepUp` issued to that origin
within five minutes, for the same RP, subject and challenge, signed `asDid` the
subject — once (`approverResponseRefusal`, consumed before signing). It takes
no second prompt; every other `auth/step-up/approve-*` stays refused by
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

**What breaks it:** letting a page pass an approver DID or key; deriving the
per-audience keys from one root; skipping the `boundTo` recompute or doing it
only in the background; recomputing a decision's digest under the step-up tag,
or unsalted; accepting an `audience` other than the pin; storing a
sealing key without the approver wrap (`unwrapSecret` accepts passthrough
silently — `loadStepUpApprover` refuses it); letting `attestApprover` sign a
`decision`; or widening either exemption past "the statement just issued, with
what the human saw". `core/tests/store.step-up-approver.mjs`
and `extension/tests/approver-policy.test.mts` pin these.

## A step-up link: the community's request, the person's answer (VTI-LNK-125 – 131)

Someone acting for the person with a key they delegated — their assistant over
`vtc-mcp`, say — can redeem a VTC step-up but never make one. The community
refuses it with a single-use handle beside the inline request, and the
assistant shows the person a `step-up` link. The person pastes it into the
popup (`OpenPastedLink`, `RUNTIME_PASTED_LINK`, extension pages only) or
clicks it on a page (`handleTriggerLink` routes `step-up` away from the
sign-in window). `background.ts::runStepUpLink` drives it:

1. `OFFSCREEN_STEP_UP_FLOW` `read` (`step-up-flows.ts`): only a community the
   wallet holds a `didSelfIssued` identity at (`isEntryFor`), or nothing is
   sent (`not-in-records`); its DID document resolved and verified;
   `auth/step-up/requests/show/0.1` from a fresh key with the handle
   (`core/vtc/step-up-handoff.ts`); the returned `request` must be an
   approve-request the community signed, to its subject, unexpired, and bound
   to the returned operation (`binding-mismatch`); the subject must be one of
   the wallet's identities there (`not-the-subject`). `notFound` is
   `step-up-gone` (outcome `expired`).
2. The same `check-step-up`, approver prompt (`via: { kind: "link" }`: the
   identity from the wallet's own record, the reason labelled as signed by the
   community) and `sign-step-up` as `approveStepUp`. There is no page and no
   origin pin: the audience is the community the read came from.
3. `answer`: the approve-response, signed by the agent as the subject
   (`signTaskAsEntry`, purpose from `proofPurposeForDocumentType`), posted to
   the community. Never back to whoever made the link.

The outcome is a notification, since the popup closes when the prompt opens.

**What breaks it:** showing anything from the link or the link's producer as
what is being approved; reading a step-up for a community not in the records;
skipping the binding recompute; answering through anything but the
community's own endpoint; or letting a page send `RUNTIME_PASTED_LINK`.
`core/tests/vtc.step-up-handoff.mjs` and `extension/tests/step-up-flows.test.mts`
pin these.

## A pasted sign-in code: the assistant's key, the person's number (VTI-LNK-105 – 107)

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

## Repo mechanics worth knowing before you start

- **Task modules are generated here, from `packages/core/trust-tasks.lock`.**
  `@openvtc/trust-tasks` deprecated its prebuilt per-task modules
  (dtgwg-trust-tasks-tf #954); core now pins the tasks it speaks with the
  `trust-tasks` CLI (`cargo install trust-tasks-cli`) and generates them with
  `@openvtc/trust-tasks-gen` into `src/specs/` — commit `trust-tasks.toml`,
  `trust-tasks.lock`, the vendored `trust-tasks/` bundles and `src/specs/`.
  Import a task as `../specs/<slug>/<M.N>/payload.js`, never
  `@openvtc/trust-tasks/<slug>/…`; from the package take only
  `@openvtc/trust-tasks/runtime` and framework specifications
  (`trust-task-discovery`, which the generator skips). The lock holds **one
  version per slug**, which makes the no-folds rule structural: importing a
  second version means moving the pin (`trust-tasks add <slug>/<M.N>`, then
  `npm run tasks:generate -w @openvtc/pnm-core`). `tests/specs.generated.mjs`
  regenerates into a temp directory and fails on any drift or hand edit.
  `trust-tasks list` shows which pins the registry has superseded; check what
  the counterparty serves before moving one, since the registry can run ahead
  of a release. Never import `_shared/components` from either tree — its names
  depend on the lock; use the name a task module re-exports.
- **Build `core` before typechecking anything that depends on it.** Each
  workspace typechecks against its dependencies' emitted, gitignored `dist`,
  so a stale `dist` produces phantom "cannot find module" / "no exported
  member" errors in source that is perfectly correct. `tsc -b` walks the
  project references and builds them in order.
- **Never `rm -rf packages/core/dist` on its own — use `npm run clean`.** The
  `.tsbuildinfo` survives the delete, so the next `tsc -b` believes the output
  is current, **prints nothing, exits 0, and emits no files**. Every dependent
  workspace then fails with "cannot find module `@openvtc/pnm-core`" across
  dozens of files, which reads like a broken package rather than an empty
  `dist`. This is the nastier sibling of the stale-`dist` trap above: there the
  build tells you something is wrong, here it reports success. The `clean`
  script removes `dist` *and* `*.tsbuildinfo`, which is the whole reason it
  exists; `tsc -b --force` also works.
- **Lint is `tsc -b`, never `tsc -b --noEmit`** — the latter is invalid when a
  referenced composite project must emit (TS6310) and fails outright.
- **Never add a cross-workspace import without the matching `references`
  entry** in that package's tsconfig, or `tsc -b` cannot know the build order.
- **`packages/core` is layered, and the layering is enforced.** Modules import
  downwards only — `util`/`http` → `did`/`didcomm`/`webauthn` → `siop` →
  `trust-tasks` → `vta` → `store`/`vault`/`device`/`provision`/`rp-login`/
  `onboarding` → `inbound` — with no cycles and no sideways imports.
  `tests/package.module-boundaries.mjs` fails the build on a violation and
  names the file; its `KNOWN_EXCEPTIONS` list may only shrink (a stale entry
  also fails). Every module directory is a published entry point, so
  `tests/package.entry-points.mjs` imports each one in plain Node with no DOM —
  core is heading for its own repo as a general-purpose library, and a browser
  global reaching a shared module is the failure that only shows up after
  someone `npm i`s it into a server. If a shared helper is needed one layer up,
  move it down rather than adding an exception.
- **CI** (`.github/workflows/ci.yml`) runs lint → build → test on Node 24
  (the `engines` floor) and 26 from a cold checkout, and asserts the MV3 invariant that
  `dist/background.js` stays a single bundle with **no dynamic `import()`** —
  a service worker cannot load one, and losing Rollup's `codeSplitting: false`
  would break the worker at runtime behind a green build.
- **The wallet writes nothing into the browser on a site's behalf.** No
  `cookies` permission, no `chrome.cookies` call anywhere in the shipped
  bundle — CI asserts both. The legacy password-site login that needed them
  (VTA performs the login, wallet injects the returned cookie jar) was removed
  rather than defended; `doVaultProxyLogin` in `src/offscreen.ts` now drops any
  cookie jar a VTA returns before it crosses the bridge. `vault/proxy-login`
  survives for the SIOP `id_token` path only, which installs nothing.
- **`packages/extension/manifest.json` is a template, not the manifest.** It
  carries no `version` (that comes from the package's `package.json`, the one
  source of truth) and no `key`. The real manifest is assembled into `dist/`
  by a vite plugin — assembly lives in `scripts/manifest.mjs`. `dist/`'s copy
  gets `key` so unpacked installs hold a stable ID; the Web Store zip
  (`npm run package`) omits it, because a new item's upload is rejected if it
  carries one. Changing the pinned key changes `chrome.runtime.id`, which is
  the WebAuthn PRF rpId (`src/holder.ts`) — it orphans every wrapped secret.
- **Host permissions are optional and requested just-in-time.** The manifest
  has `optional_host_permissions`, not `host_permissions`, so nothing is
  granted at install. `chrome.permissions.request` needs a live user gesture
  and throws in a service worker, so the background only *checks*
  (`hasOriginPermission`) and reports `HOST_PERMISSION_REQUIRED` with the
  origin; the popup does the asking, and the request must be the **first**
  `await` in the click handler or the gesture is already spent. This works
  only because DID resolution needs no grant (the webvh hosting service
  serves `Access-Control-Allow-Origin: *`) — the VTA does *not*, since
  vta-service uses an origin allowlist. See `src/host-permissions.ts`.
- **No static `content_scripts`, and don't add one back.** The page provider
  is registered at runtime for granted origins only
  (`src/content-registration.ts`); a manifest match would re-grant blanket
  host access and double-inject. CI asserts the packaged manifest has none.
  Two consequences: `registerContentScripts` needs the host permission first,
  so the reconcile must re-run on every `permissions.onAdded`/`onRemoved` and
  on cold start; and registration never reaches already-open tabs, so callers
  reload the tab after granting. Anything that used to read
  `manifest.content_scripts` for a match list must read the grants instead —
  `broadcastWalletEvent` silently reached no tabs when it didn't.
- **A browser cannot read a `Location` header, so agent-name stage 1 must
  follow the redirect.** `fetch(url, { redirect: "manual" })` returns an
  opaque-redirect response — status 0, no headers — on every host, and when the
  target is a `did:` URI Chrome refuses the request outright in the network
  stack (`net::ERR_UNSAFE_REDIRECT`), surfacing as a bare `TypeError: Failed to
  fetch`. No extension API is given the header either: `webRequest` never fires
  the callback that would carry it. `fetchAgentName` in `src/background.ts`
  therefore sends an `Accept` that includes `text/html` and follows the
  redirect; the webvh hosting service content-negotiates that into a same-origin
  redirect to the DID's log, and `didFromNameResponse` takes the DID from the
  landing URL or body. That is safe only because the DID is a *candidate* —
  stages 2 and 3 still have to pass — so don't shortcut it into a trusted
  answer. Node's `fetch` does expose `Location`, which is why the unit tests
  cover both shapes.
- **`@swc/core` and `@swc/wasm` are pinned below 1.16, and the pin is load
  bearing.** `vite-plugin-top-level-await` (1.6.0, its latest) hands swc a
  hand-built AST node and calls `printSync`; swc 1.16 tightened AST validation
  and rejects it with `missing field \`type\``, taking out the `pwa` and
  `extension` vite builds. The plugin declares `@swc/core: ^1.12.14`, so a
  caret happily resolves the version that breaks it — which is why this is a
  root `overrides` entry (`~1.15.47`) rather than anything a workspace can
  express. Both packages are pinned, not just `core`: the plugin falls back to
  `@swc/wasm` where there is no native binding, so pinning one leaves the same
  break waiting on a different platform. **Verified 1.16.0 and 1.16.2 both
  fail**, so this is the 1.16 line rather than one bad patch. Lift it only when
  the plugin ships a fix — and re-run `npm run build`, because `npm test`
  passes either way (the failure is in the bundler, not the type checker).

- **Stub `Response` objects with a real `Response`**, not an `{ ok, json }`
  literal. A hand-rolled stub only implements whatever the code happened to
  call when it was written, and stops representing a Response the moment the
  code reads the body a different way.
- **Node unrefs the timer behind `AbortSignal.timeout`**, so a test awaiting
  one needs something else holding the event loop open or the process exits
  first — it passes locally and fails in CI as "Promise resolution is still
  pending".
