<!-- Split out of CLAUDE.md; indexed there. Binding for any change in this area. -->

# The member's calendar: the agent's answer, shown as given (VTI-CAL-001 – 071)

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
