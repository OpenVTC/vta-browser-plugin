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
- **A link that stops before the answer is sent is removed**, so none is left
  half made. After it is sent nothing is removed or
  sent again: the agent may have redeemed the code.
- **Limits and scope are the owner's to give.** Nothing is filled in, and
  "anywhere" is never the default. Amounts are read digit by digit into minor
  units; there is no "unlimited".
- **No card number is asked for or shown**, only a brand and last four digits.

**What breaks it:** keeping or logging the code or either address; opening a
page whose redirect is not ours; dropping the `state` check; resending an
answer; defaulting the scope or a limit; or letting a web page start or finish a
link (no `payments/instruments/*` task is page-requestable).
`core/tests/payments.mjs` and `extension/tests/payments-pane.render.test.mts`
pin these.
