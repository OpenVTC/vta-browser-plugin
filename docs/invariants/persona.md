<!-- Split out of CLAUDE.md; indexed there. Binding for any change in this area. -->

# The holder's own identity crosses the boundary one way, downwards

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
