<!-- Split out of CLAUDE.md; indexed there. Binding for any change in this area. -->

# Setup asks two questions, and they are not the same question

**How far this wallet's authority reaches** and **which context it keeps its
own settings in** are separate, and collapsing them is the mistake the flow is
shaped to prevent. A management console needs authority over every context
*and* one ordinary context to store its state in; expressing "everywhere" by
leaving the context blank would leave it nowhere to put that.

So `onboard-view.tsx` asks both, always. The old flow asked neither properly:
it offered "let the agent choose" (omit `payload.context`, let the inference
rules run) and the reply does not have to name what they picked — so a wallet
could finish onboarding without knowing where its own configuration had landed.
`context` is now a **required** input to `runProvisionIntegration`, which also
makes `provision/integration:contextRequired` unreachable: inference never
runs. The picker that recovered from it was deleted rather than kept for a case
that cannot arise.

**The scope is a wire field, and it is new.** `adminScope: "context" |
"unrestricted"` on `provision/integration/0.3` — `context` (default) binds the
minted admin to the target context, `unrestricted` binds it to none, which is
what an ACL reads as a super-admin. Before it existed the VTA wrote
`allowed_contexts: vec![context]` unconditionally, so **a wallet could not come
out of provisioning as anything but a context admin** and the console had no
way to be granted what it needs. The ephemeral relayer's own super-admin-ness
was never inherited; it only ever affected context inference and inline context
creation.

**Two floors, and both are correctness constraints rather than version
preferences.** `@openvtc/trust-tasks` **0.17.4** is the first binding declaring
`adminScope` and the `context` / `adminScope` summary members; below it this
package cannot name them. `trust-tasks-rs` **0.18.3** is the first schema the
VTA can carry them under, and the VTA pins it as a floor for a reason worth
knowing here: its dispatch spine validates **outgoing** responses against that
embedded schema, not just inbound payloads. Against 0.18.2 the members are
emitted and then rejected by the agent's own guard, so a provisioning that
fully succeeded comes back `500 responseSchemaViolation` — not a dormant
feature, a broken one.

**The order of the two questions differs by scope, and that is forced.** The
grant command has to match the scope and only the operator can run it:
`unrestricted` prints `pnm acl create … --role admin` with **no** `--contexts`,
so the home context is asked *after* the grant, from the list the now-authorised
ephemeral reads (`OFFSCREEN_ONBOARD_CONTEXTS`, speaking as the ephemeral —
distinct from `OFFSCREEN_LIST_CONTEXTS`, which speaks as a holder that does not
exist yet). `context` scope prints `--contexts <id>`, so it must be asked
*before*, as a text field.

**`grant-command.ts` is a `.ts` module with tests because a printed string is a
security decision here.** Both ways of getting it wrong are silent: omit
`--contexts` and the operator grants the whole agent while the screen says one
context; include it for an unrestricted wallet and the provisioning is refused
after they ran a command they were told was right. It also ended a live bug —
the flow printed `--role super-admin`, which `pnm acl create` does not accept
(the roles are `admin`, `initiator`, `application`, `reader`; super-admin is the
*shape* of an admin grant, not a role name).

**The command also names `--capabilities persona-holder`**, always for
`unrestricted` and opt-in for `context`. Since VTI #1673 no role — super-admin
included — reaches the holder's attribute pool; only an entry granted the
capability by name does, and the VTA carries it across the hand-off rollover
(#1573). It is additive, so it does not narrow the admin role; it is the *only*
capability the grant may name, since any other name there is a narrowing. Only
an unscoped operator may confer it, which is why asking for it moves
`needsSuperAdminOperator` for a context-scoped grant too.

**What is stored is what the agent said, never what was asked.**
`Connection.homeContext` and `Connection.agentScope` come from
`summary.context` and `summary.adminScope` on the reply. An agent that does not
implement `adminScope` ignores an `unrestricted` ask and writes a
context-scoped entry *while replying success* — indistinguishable from having
honoured it, except by the echo. Absent reads as `"context"`. On a connection
made before any of this, both are absent, and `WalletStanding` in
`setup-pane.tsx` says "not recorded" rather than guessing.

**What breaks it:** making `context` optional again anywhere on the path;
reading `adminScope` back from the request instead of the reply (`?? "context"`
is the fallback, never `?? opts.adminScope`); building the grant command
anywhere but `grant-command.ts`; offering inline context creation on the
context-scoped path (the agent's context-create gate is super-admin-only, so it
could only ever fail); or sending a context on an unrestricted `prepare`, which
would render as `--contexts` and scope the very ephemeral that then has to
confer an unrestricted admin. `tests/grant-command.test.mts` and
`tests/onboard-scope.render.test.mts` pin each of these.

## The bundle is for the agent that was asked, and the ephemeral expires

`runProvisionIntegration` stores its result under the `vtaDid` the wallet
asked, and refuses a sealed bundle whose `vta_trust.vta_did` names another
agent (`assertBundleForAgent`) — taking the bundle's word would file the admin
key under an agent the operator never onboarded, or over one they had.

The prepared ephemeral (`onboard:pending`) is stored in the clear and, once the
grant command has run, holds that grant at the agent. It lives
`ONBOARD_TTL_MS` (an hour): `readPendingOnboard` deletes an expired one, and the
offscreen boot reads it to sweep. It is not deleted on a failed connect — a
retry (a `MediatorRequiredError` answer, a transient failure) needs the same
ephemeral the grant was written for.

**What breaks it:** trusting the bundle's agent over the asked one; reading
`ONBOARD_KEY` directly instead of through `readPendingOnboard`.
