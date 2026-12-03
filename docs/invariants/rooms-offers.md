<!-- Split out of CLAUDE.md; indexed there. Binding for any change in this area. -->

# A community's offers of its rooms: accepted from the wallet, as the member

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
