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

**The store is one key per record** (`inbound:pending/v2:<agent>|<sender>|<id>`),
because inbound frames are handled concurrently and a shared array written by
read-modify-write lost a record that had already been acked. Each sender is
bounded on its own, so a flood evicts the flooder's records, not a consent
request. The dedup claims, which stay one record, serialize through a
module-level queue.

**What breaks it:** making `onInboundMessage` return before the write settles
(dropping the `await`, moving the persist after a branch, or handling a message
type on a path that skips it), or relaxing the `vti-didcomm-js` floor below
0.6.2; or putting the records back under one key. `pending.ts` is deliberately separate from `dedup.ts` — dedup answers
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

## Area invariants — read the file before touching the area

Each area below has load-bearing rules (and a **"What breaks it"** list) in
`docs/invariants/`. They are as binding as this file: **read the matching doc
before changing code in that area**, and update the doc when the rule changes.

| Doc | Read before touching |
|---|---|
| [`outbound-signing.md`](docs/invariants/outbound-signing.md) | `signOutboundTask`, any channel (`RestChannel`, `TspChannel`, `DidcommVtaTransport`), `getVtaBearer`, RP sign-in/step-up signing, proof purposes. Every outbound Trust Task is signed **by the channel**, `SigningIdentity` required. |
| [`onboarding-scope.md`](docs/invariants/onboarding-scope.md) | `onboard-view.tsx`, `runProvisionIntegration`, `grant-command.ts`, `adminScope`/home context. Store what the agent *replied*, never what was asked. |
| [`manager-console.md`](docs/invariants/manager-console.md) | `manager.html`, `vite.config.manager.ts`, `@openvtc/pnm-core/admin`, `RUNTIME_MANAGER_TASK`, the `dist/` admin guard. |
| [`persona.md`](docs/invariants/persona.md) | `persona/*`, `panes/persona*.tsx`, `identity-graph.ts`, `world-model.ts`, claim sensitivity/reveal, disclosure step-up, pagination (`collectPages`), the render-test harness (`tests/harness/`). |
| [`rooms.md`](docs/invariants/rooms.md) | `@openvtc/pnm-core/rooms`, `panes/rooms*.tsx`, record verification, member names, room watch, files/writes from the console. |
| [`rooms-portal.md`](docs/invariants/rooms-portal.md) | `window.vtaWallet.rooms.*`, `room-page-*.ts`, room grants, reaction/session grants, portal room watch ports. |
| [`rooms-offers.md`](docs/invariants/rooms-offers.md) | `room-offers-*.ts`, `rooms-offers.tsx`, `rooms-communities.tsx`, accepting community offers, renewals. |
| [`mediator-lens.md`](docs/invariants/mediator-lens.md) | `panes/mediator.tsx`, `@openvtc/pnm-core/mediator`, `LENS_TASK_TYPES`, mediator frames / `vti-didcomm-js` `^0.11` floor. |
| [`key-material.md`](docs/invariants/key-material.md) | Anything near `vta/seeds/*` (banned everywhere), `rooms/keys/file-key`, `room-files-offscreen.ts`, `ROOM_FILES_PORT`. |
| [`dids.md`](docs/invariants/dids.md) | Listing DIDs (`didsList`, `vta/dids/*`) — method-neutral, never per-method lists. |
| [`transports-and-inboxes.md`](docs/invariants/transports-and-inboxes.md) | `activeTransport`/`TransportHealth`, `buildVtaSession`, `settings.inboxes`, `reconcileInbound`, `setInbox`, `transport-diagnosis.ts`, CORS self-test. |
| [`elections.md`](docs/invariants/elections.md) | `window.vtaWallet.elections.*`, `elections-page*.ts`, `election-consent.tsx`. The page never sees a choice. |
| [`notifications.md`](docs/invariants/notifications.md) | `@openvtc/pnm-core/notifications`, `panes/notifications.tsx`, `window.vtaWallet.notifications.*`. |
| [`calendar.md`](docs/invariants/calendar.md) | `panes/calendar*.tsx`, `findtime`, `hosted-events`, connectors / connect wizard / connector help. Feed addresses and OAuth codes are never kept. |
| [`payments.md`](docs/invariants/payments.md) | `@openvtc/pnm-core/payments`, `panes/payments.tsx`, `payment-links.ts`, linking a payment account. The provider's code is relayed once and never kept. |
| [`step-up-and-pasted-links.md`](docs/invariants/step-up-and-pasted-links.md) | Step-up approvers (`approverIdentity`, `approveStepUp`, `approveDecision`, `approver-policy.ts`), step-up links, pasted sign-in codes (`RUNTIME_PASTED_LINK`), payment approval devices (`window.vtaWallet.payments.*`, `payments-page*.ts`). |

Cross-cutting rules that hold across these areas:

- **Rooms, persona pool, mediator ops and admin are subpath-only** in
  `@openvtc/pnm-core` — never re-export them from the root barrel; CI guards
  `dist/` for their task URIs with named file exceptions.
- **A page is not a member, a holder, or an operator.** `requestTask` takes an
  **allow-list** (`PAGE_REQUESTABLE` in `page-task-policy.ts`: exactly the tasks
  relying parties send today); everything else is refused, and the named
  family refusals (`persona/`, `rooms/`, `messaging/`, …) say which wallet
  method to use instead. Adding a task there is a decision with a test, never
  the absence of a refusal. `signTrustTask` shows the whole envelope it signs.
- **Key material is refused at run time too.** `offscreenTaskRefusal`
  (`materialTaskRefusal` — `vta/seeds/`, `keys/export-secret`, `vta/backup/`, …
  — plus `rooms/keys/file-key`) runs in `doRequestTask` before a session is
  built, for every caller. The CI greps only see URIs in the bundle, never a
  type string supplied at run time. The file-key slug lives in
  `offscreen-task-policy.ts`, imported only by `offscreen.ts`, because
  `page-task-policy.ts` is bundled into `background.js`, where CI forbids it.
- **Who may send what is deny-by-default, on `sender.url`, never `sender.id`**
  — every content script carries the extension's id. `senderRefusal`
  (`sender-gating.ts`) runs before any background handler: a page context may
  send only `PAGE_FACING_RUNTIME_TYPES`, the offscreen document's reports come
  only from `offscreen.html`, a consent decision only from `confirm.html`. The
  offscreen listener refuses every op from a non-extension sender up front. A
  new internal type needs nothing; a new page-facing one goes in the list.
- **`chrome.storage.local` is closed to content scripts** (`setAccessLevel`
  `TRUSTED_CONTEXTS`, at every worker start), because it holds trusted sites,
  origin pins, room grants and the connection. A content script that needs a
  fact asks the background (`RUNTIME_WALLET_READY`).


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
  `npm run tasks:generate -w @openvtc/pnm-core`). **One recorded exception:
  approval versions the counterparty decides — those wallet sign-in
  negotiates, and the step-up answer.** There are two current
  `auth/oob` exchanges, and which one a sign-in uses depends on both parties.
  The attested exchange (claim 0.2, prove 0.3, identify 0.1, respond 0.3,
  grant 0.3, through `vault/sign-trust-task/0.2` with a
  `task-consent/decision/0.2`) is served only by a service whose own keys are
  not separated by role (the did-hosting control plane, a `SingleKey`
  community), and only an identity at key assurance level 1 can sign its
  grant. The operational exchange (claim 0.4, prove 0.6, identify 0.2,
  respond 0.5, grant 0.5, through `vault/sign-trust-task/0.4` with a
  `task-consent/decision/0.3`) is served by every vtc-service community, and
  an identity at any level can sign its grant. So those slugs are pinned as
  arrays in `trust-tasks.toml` (`"auth/oob/grant" = ["0.3", "0.5"]`,
  `trust-tasks update`). The claim starts in the exchange the identity's DID
  document suggests (`separatesKeysByRole`, `oobExchangeFor`), and moves to
  the operational one with a fresh `K_a` when the community refuses an
  attested claim as `unsupportedVersion`. **And `auth/step-up/approve-response`
  (`["0.7", "0.8"]`)**: a step-up is answered at the version the relying party
  expects (`stepUpApproveResponseTypeFor`, the hold's `expects`) — 0.8, signed
  for `authentication` (VTI-KEY-089), whenever it is named, never downgraded;
  0.7 (`assertionMethod`) when the request names no version, because the
  did-hosting control plane accepts only 0.7 and the wallet's `rp-login`
  step-up answers it. The VTA's disclosure refusal names both in
  `details.expects`. **And the VTC step-up link (`["0.1", "0.2"]` for
  `auth/step-up/requests/show`, `["0.5", "0.7"]` for
  `auth/step-up/approve-request`)**: the link carries no `expects` and no show
  version, so the wallet reads with show 0.2 and, only when the community
  refuses that as `unsupportedVersion` / `unsupportedType`, again with 0.1 as
  the same identity (VTI-LNK-129; `requests/show:notFound` is final). Each
  show version fixes the approve-request it returns and the answer
  (`READING` in `vtc/step-up-handoff.ts`, `stepUpAnswerTypeFor`): show 0.1 →
  request 0.5, answer 0.7; show 0.2 → request 0.7, answer 0.8 — or 0.7 for a
  level-1 subject whose document lists no `authentication` key (producer
  item 5), which the link flow never meets, because a 0.2 read is answered
  only to the subject's `authentication` proof. Retire 0.1 of both once the
  VTCs drop show 0.1. `check-task-versions.mjs` names these slugs; no other
  slug gets a second version by analogy. `tests/specs.generated.mjs`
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
  The page-world `provider.js` is registered the same way, in the `MAIN`
  world, and built as an IIFE (`vite.config.provider.ts`): it is **not** a
  web-accessible resource, because any site could fetch one to detect the
  wallet. CI fails on `web_accessible_resources` in the packaged manifest. And a
  page-facing call re-checks the origin's grant every time (`hasOriginPermission`
  in the listener preamble): a revoked grant unregisters the scripts, but a copy
  already injected runs until its tab reloads.
- **A site's operations go to the agent it signed in through, not the active
  one.** A wallet can hold several agents, and the sign-in window offers every
  agent's identities, so the identity a site knows may live at an agent that is
  not active. The origin pin records it (`agentDid`, written by every pin
  path), and `siteConnection(origin)` in `background.ts` is the one place that
  turns an origin into an agent: step-up, `signTrustTask` (and the key
  authorization it routes), `requestTask`, disclosure, `walletProfile` /
  `proxyLogin`, and every portal gate's `active(origin)`. Reaching for
  `readActiveConnection()` in a handler that has an origin signs as the wrong
  identity — the step-up then fails as "addressed to …, not this wallet".
  A pin with no `agentDid`, or one naming a forgotten agent, falls back to the
  active agent.
- **A page proxies only to its own relying party.** `apiGet`/`apiPost` reach the
  page's own origin or the base URL its approved sign-in pinned
  (`proxyTargetRefusal`), never another granted origin; loopback `http:` is
  dev-build only. A page learns mediator session *states*, not mediator DIDs,
  and `consentgranted` goes only to the origins that proposed that payload.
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
