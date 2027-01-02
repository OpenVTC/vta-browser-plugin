<!-- Split out of CLAUDE.md; indexed there. Binding for any change in this area. -->

# A portal page votes through the wallet, and never sees a choice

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
chose with `castDelayMs`, capped, then the ballot box's door and `postCast`) → `castKeep`
(`pcsVoterReceipt`), each step reported as a `CastProgress` in
`chrome.storage.session` under `ELECTION_PROGRESS_PREFIX + consentId`, which
the window follows with `storage.onChanged`. Closing the window early never
stops the cast; a failure it can no longer show opens a `kind: "cast"` window.
A vote is remembered in `chrome.storage.local`
(`remembered-votes.ts`, `election-vote:` + `ticketKey`): the day, the outcome and
the election's digest. It is noted as `sent` before the VTA is
asked for the cast, and nothing is sent without that note; the ballot box's answer
replaces it. It is taken back only where the vote is certainly not in
(`NOT_TAKEN`). The note holds the closing time too, and the last vote with a known
outcome: it ends a day after voting closed (`standingVote`), at a read or when the
worker starts, and leaves that vote. One vote at a time is sent in an election
(`sending`), from whatever window it comes. A failed cast offers another only
where that can work (`NO_USE_AGAIN`). Otherwise the next ballot window says first that a vote may be in,
so a second, different one is never cast unawares. The background stays awake until
the outcome is remembered (`awake`), since the page has its answer and the window may be closed. Records of another form are brought to
this one when the worker starts, before any vote is read. The next ballot window
opens on "You voted…", offering a change only where `revote` is `replace` and
voting is open. The page is told none of this.

**A check and a second vote are held to the election voted in.** Where the
community shows another digest than the remembered one, or a tombstone with
another, the check is refused and the vote not sent, which only the window says.
Where the wallet remembers no digest, a check takes the one the agent gives for
the ticket; where that is missing too, the window says that this was not checked
(`notHeld`). The receipts themselves are the
agent's to keep. Voting is over once its period is, by the wallet's clock: the
community's `state` is one sign of it, never the only one (`closingCheckpoint`).
A head's size and date are read from the document the ballot box signed, and the
community's copy beside it must say the same. Where the manifest allows an early
close and the election is closed, the newest head is taken, and the window gives
its date and says that voting was closed early.

**A receipt the agent has not checked says nothing against the vote.** Where the
agent says that it stored one (`stored`), the vote is told as in, with the
agent's words apart; where it refuses the receipt, the vote is told as sent, and
neither as counted nor as failed, and the window offers the receipt for saving.
The agent's list names unchecked receipts beside the checked ones
(`receiptsExtOf`). A check sends each with the same evidence, and the window
says whether the board holds its entry, and whether checking again can change
anything. An agent that names none is read as before.

A deleted board's head is held to the closing time the agent gives for the
ticket. Where nothing settles whether a head is the last (`untold`), after an
early close or for a deleted board, the window says so, and a head from before a
vote does not make the vote missing.

**The ballot box is asked after the pause.** `castPost` looks up its DID and
posts, in that order, once the pause is over; `receiptsCheck` waits a pause of
the same kind before its first request, and reads and waits in the same way where
there is no receipt to check (no `endpoint`). The cast goes only to the door the ballot
window named. The ballot box's DID is also looked up when the ballot window opens
and when a check starts: the wallet must know the door to ask whether it may
reach it.

**A manifest is the one its digest names** (VTI-VOT-012). `requireElectionShown`
(`vtc/election-shown.ts`) holds every `show` answer to what was asked, the
election and the community, and works out the manifest's digest itself: the
stated one must equal it. It runs in one place, the offscreen `show`, so it
covers each read: the page's, a ticket's, the ballot window's, the cast's, a
check's and a notified election's. A ticket carries what the member was shown
(`agreed`) and a cast its ballot's `manifestDigest`; either is refused where the
fresh read's differs. As both digests are worked out from a manifest, equal ones
are one manifest.

**The disclosure beside a manifest does not contradict it** (VTI-VOT-090). The
digest covers the manifest alone, so `requireElectionShown` also refuses a
`disclosure` that states another ballot box, board visibility, auditors, revote,
trustees or roll (`requireDisclosureAgrees`). The board's visibility, revote and
the roll are shown from the manifest. A roll's party is always named by the DID
there, since that is whose credential the member presents; its name and kind are
the community's word, and are said to be.

**What a community writes never stands inside the wallet's own sentences**
(`shown-text.ts`). Titles, questions, options, descriptions and names are shown
on lines of their own, in `<bdi>`, without characters that hide or reorder (a
joiner stays only where a script or an emoji is spelled with it), and
cut past a length with a mark that says so; a name also loses its quotation
marks. Only a question a refusal quotes stands in one, cleaned as a name. This
is for display alone: the manifest and the ballot are not touched. A DID does
stand in the wallet's sentences, so a manifest with a party no DID can name is
refused (`requireDisclosureAgrees`).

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

**What breaks it:** using a stated digest the wallet did not work out, or reading
an election past `requireElectionShown`; returning a ballot, a cast, a receipt or "voted" to the page
(the remembered vote included); storing a choice; presenting a membership the
member was not first told of, or one issued by any DID but the roll's own;
rendering a ballot in a page; sending a cast or a ballot to the community's
endpoint; signing a cast with any key but the one the VTA made for it.

## Whether a window opens tells the page nothing

A page names the party (`memberOf`) it wants an election read as. Refusing at
once when the member holds no credential from it — where a holder gets a
disclosure window — told any portal whether this member belongs to any party
it cares to name. So `show` and `takeTicket` open the `disclose` window either
way (`notHeld: true` says there is nothing to show and offers only Close), and
the page gets the same `declined` a Cancel gets. `takeTickets` opens its window
whenever an election in the batch was checked for a credential, listing the
ones `notEligible`; the page learns those only if the member approves.
`presentCredential` in the directory does the same (`PreparedPresent.notHeld`).

**What breaks it:** a refusal that depends on a held credential and returns
before a window, or one whose code or message differs from a Cancel's.
