<!-- Split out of CLAUDE.md; indexed there. Binding for any change in this area. -->

# A portal page uses rooms through the wallet's own methods (P7b)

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
record's manifest, refused in a sealed body's. A manifest in the clear is taken
only where the member's agent, asked to read the record too (`rooms/keys/read`)
before the blob is fetched, says it knows of nothing that makes the room a sealed
one (`notKnownSealed`, `refuseUnlessOpen`); an agent that refuses, does not answer
or predates the check has not confirmed it. `rooms/keys/list` is not enough: it
names no room whose Welcome is still to come. `putRoomFile` asks
`refuseOpenIfHeld` before it seals or uploads; the opener is handed the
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

**A transfer keeps the background awake, and an upload's end is always told.**
A port does not keep a service worker running, so `servePort` holds it
(`holdAwake`) from the page's request until the transfer is done, has failed or
went silent (`TRANSFER_SILENCE_MS`). When the page goes, a download stops. An
upload the member agreed to is sent `cancel`, which stops it up to the moment its
record is written, and its answer is waited for: a notice says whether the file is
in the room, is not, or may be, or that a record which does not open may be left
(`recordLeftBy`: an earlier attempt was stored at another version). While the page is there, it gets that answer.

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

## What a write prompt shows is what is written

The write prompt shows the whole body (to `PROMPT_BODY_CHARS`, the cut marked),
a note's description and tags, all through `displayText` (`prompt-text.ts`),
which removes bidi overrides, isolates and invisible characters. A reply or
reaction that names a record `version` is refused (`recordChanged`) when the
record is no longer that version: the host serves only the current text, and a
prompt must not show it over a write bound to another. A session grant's
`cover()` reserves its place in the rate when it covers, so writes started
together cannot all read "under the limit".
