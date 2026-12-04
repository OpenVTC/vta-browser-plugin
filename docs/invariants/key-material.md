<!-- Split out of CLAUDE.md; indexed there. Binding for any change in this area. -->

# Key material never reaches a browser, and that is enforced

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

**The guard only sees what ships.** A type string supplied at run time — by a
page through `requestTask`, or by any extension page through the console relay
— never appears in `dist/`. So `materialTaskRefusal` (`page-task-policy.ts`)
refuses the material families in `doRequestTask`, beside the key, before any
session is built, whoever asked.

**What breaks it:** adding a seeds client to `packages/core`; relaxing the guard
to allow `manager.js` "for symmetry" with the admin one; or reading this as
advice rather than a refusal.

## One piece of material does reach the browser: a room file's key, offscreen only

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

## A stored seed must be its record's key

Every agent's holder record is sealed under the one passkey key with no record
binding, so a wrapped secret copied between records decrypts cleanly.
`loadHolderStrict`, `rewrapHolderV4Secret` and `loadApproverIdentity` call
`assertSeedIsDid`: the seed must expand to the `did:key` the record names. And
`loadApproverIdentity` refuses a record whose algorithm is not the caller's
wrap — an approver is always minted wrapped, so a plaintext one was written by
someone else, and would sign decisions with no gesture.
