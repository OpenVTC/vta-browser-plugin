<!-- Split out of CLAUDE.md; indexed there. Binding for any change in this area. -->

# Data rooms: custody on screen, and a second family a page may not drive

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
— sealed or in the clear as `rooms/info` says, never assumed, and *in the clear*
only where the member's agent holds no keys for the room (`refuseOpenIfHeld`,
`rooms/keys/list`, asked in `roomInfoAsMember`): a tier is fixed at creation and
only a sealed room has keys. An agent that does not answer refuses the write;
its silence is never read as "open". The console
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
