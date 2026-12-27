<!-- Indexed in CLAUDE.md. Binding for any change in this area. -->

# Payment accounts: the owner links, the agent keeps

The console's **Payments** pane (`manager/panes/payments.tsx`,
`manager/payment-links.ts`, over `@openvtc/pnm-core/payments`) is the owner's
part of a rail that links an account at its provider (`enrolment:
"accountLink"`, Stripe Link): `payments/instruments/enrol` answers the
provider's page, the owner approves there, and
`payments/instruments/authorize` hands the agent the `state` and `code` the
provider returned. The tasks are drafts pinned from VTI's `payments` branch by
`scripts/pin-payments-drafts.sh`. Community payment approval devices are a
different flow: `step-up-and-pasted-links.md`.

- **The enrolment names this wallet's own address** (`redirectUri`,
  `chrome.identity.getRedirectURL("payments")`). The agent accepts only one its
  operator lists (`[payments.link] redirect_uris`), character for character, and
  keeps it for that enrolment, so one agent serves this wallet and other apps.
  Refused (`payments:redirectNotAllowed`), the pane says which address to add.
- **The page is opened only when it returns here.** `readLinkRequest` reads
  `state` and `redirect_uri` from the page's address first; a redirect that is
  not `chrome.identity.getRedirectURL("payments")`
  (`https://<extension-id>.chromiumapp.org/payments`) belongs to another app,
  so nothing is opened and the pane says which address to register.
- **The answer is read only at that address and with that `state`**
  (`readLinkReturn`); a member twice is refused, and no error repeats a value.
- **The code is relayed once and kept nowhere**: the flow's locals, then the
  agent. The agent redeems it with a secret and a verifier only it holds.
- **Signed as the owner.** The pane sends through `managerSender`, so the
  offscreen document mints and signs as the holder, and the holder that
  enrolled is the owner the agent requires.
- **A link that stops stays at the agent, not finished** (user decision,
  2026-12-27), whether the window was closed, the provider or the agent refused,
  or the browser restarted. Nothing is kept here to finish it with: **Continue**
  (`continueLink`) asks `payments/instruments/get`, which gives the owner the
  provider's page again, or a fresh one where its `state` lapsed (30 minutes) or
  was used. The page gets the same checks as at enrolment. One another tab has
  finished is shown as it stands.
- **Only the owner removes one**: **Give up and remove**, a two-step like every
  removal, whose preview is read from the agent then, since another tab may have
  finished it. The flow itself never sends `instruments/delete`.
- **An answer is never sent twice.** After any stop the agent is asked how the
  instrument stands, since it may have redeemed the code.
- **Limits and scope are the owner's to give.** Nothing is filled in, and
  "anywhere" is never the default. Amounts are read digit by digit into minor
  units; there is no "unlimited".
- **No card number is asked for or shown**, only a brand and last four digits.

**What breaks it:** keeping or logging the code or either address, the page from
`instruments/get` included; removing an account the owner did not say to remove; opening a
page whose redirect is not ours; dropping the `state` check; resending an
answer; defaulting the scope or a limit; or letting a web page start or finish a
link (no `payments/instruments/*` task is page-requestable).
`core/tests/payments.mjs` and `extension/tests/payments-pane.render.test.mts`
pin these.
