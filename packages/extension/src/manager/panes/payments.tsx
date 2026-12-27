// Payments: the member's payment accounts at their agent, and linking one.
//
// The owner's part of an account link (`payments/instruments/authorize`): the
// agent names the provider's page, the member approves there, and this console
// relays the answer (`../payment-links.ts`). No card is typed or shown here; the
// provider keeps it. Limits are the member's and required, so nothing is
// filled in for them.

import { useState } from "react";
import {
  paymentsInstrumentsDelete,
  paymentsInstrumentsGet,
  paymentsInstrumentsList,
  paymentsProviders,
  type PaymentInstrument,
  type PaymentRail,
  type PaymentScope,
} from "@openvtc/pnm-core/payments";

import { c, font, t } from "../../theme.js";
import { Button, Empty, Note, Panel, Pill } from "../../ui.js";
import type { ConsentRequiredError } from "../carrier.js";
import { chromeIdentity, type SignInWay } from "../connectors.js";
import { ConsentCeremony, Destructive, runMutation } from "../destructive.js";
import {
  INSTRUMENT_WORDS,
  OtherAppRedirectError,
  continueLink,
  isLinked,
  limitsOf,
  linkAccount,
  linkRails,
  type LimitsForm,
} from "../payment-links.js";
import { managerSender } from "../sender.js";
import { LoadError, Loading } from "../table.js";
import { useAsync } from "../use-async.js";
import type { Parties } from "../use-vta.js";

const row = { display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" as const, fontSize: t.sm };
const input = {
  background: c.ground,
  border: `1px solid ${c.line}`,
  borderRadius: "var(--w-r-sm)",
  color: "inherit",
  padding: "5px 8px",
  fontSize: t.sm,
  width: 110,
};

function scopeWords(s: PaymentScope): string {
  if (s.kind === "vta") return "anywhere at your agent";
  return s.kind === "context" ? `in ${s.path}` : `in ${s.path} and beneath it`;
}

/** Finish an account that is "not finished": the agent gives the provider's
 *  page again, so this works after a closed window, a lapsed page, or a restart. */
function ContinueLink({ parties, item, way, onChanged }: { parties: Parties; item: PaymentInstrument; way: SignInWay; onChanged: () => void }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [consent, setConsent] = useState<ConsentRequiredError | null>(null);
  const go = async () => {
    setBusy(true);
    setError(null);
    setConsent(null);
    const finished = await runMutation(
      async () => {
        try {
          await continueLink(managerSender, parties, item.instrumentId, way);
        } catch (e) {
          if (!(e instanceof OtherAppRedirectError)) throw e;
          throw new Error(
            `This was started in another app, which the provider sends you back to (${e.redirectUri}). Finish it there, or give up and link it again here.`,
          );
        }
      },
      { onConsent: setConsent, onError: setError },
    );
    setBusy(false);
    if (finished) onChanged();
  };
  return (
    <>
      <Button kind="primary" disabled={busy} onClick={() => void go()}>
        {busy ? "Waiting for you at the provider…" : "Continue"}
      </Button>
      {error && <Note tone="danger">{error}</Note>}
      {consent && <ConsentCeremony pending={consent} />}
    </>
  );
}

function RemovalCost({ item }: { item: PaymentInstrument }) {
  if (item.status === "pending") {
    return (
      <span>
        {item.label} was never finished. Giving up removes it, with the limits you set, and it cannot be continued. To
        finish it instead, cancel and choose Continue.
      </span>
    );
  }
  return (
    <span>
      {item.label} is {INSTRUMENT_WORDS[item.status]}. Once removed it can pay for nothing more, and your agent's
      access to the account ends at the provider. Agents you let spend from it lose that too.
    </span>
  );
}

function InstrumentRow({
  parties,
  item,
  way,
  onChanged,
}: {
  parties: Parties;
  item: PaymentInstrument;
  /** How to continue it, when it is one that can be continued here. */
  way: SignInWay | null;
  onChanged: () => void;
}) {
  const mine = item.owner === parties.holder.did && !item.governance;
  const pending = item.status === "pending";
  return (
    <div style={{ ...row, justifyContent: "space-between" }}>
      <span style={row}>
        <strong>{item.label}</strong>
        {item.lastFour && (
          <span style={{ fontFamily: font.mono }}>
            {item.brand ?? "card"} ••{item.lastFour}
          </span>
        )}
        <Pill tone={item.status === "active" ? "ok" : "warn"}>{INSTRUMENT_WORDS[item.status]}</Pill>
        <span style={{ color: c.muted }}>{scopeWords(item.scope)}</span>
      </span>
      {mine && item.status !== "removed" && (
        <span style={row}>
          {pending && way && <ContinueLink parties={parties} item={item} way={way} onChanged={onChanged} />}
          <Destructive
            label={pending ? "Give up and remove" : "Remove"}
            // Asked again, not read from the list: another tab may have
            // finished it, and removing it then ends a working account. Only the
            // instrument is kept of the answer, never the provider's page.
            preview={async () => (await paymentsInstrumentsGet(managerSender, parties, item.instrumentId)).instrument}
            renderPreview={(i) => <RemovalCost item={i} />}
            commit={() => paymentsInstrumentsDelete(managerSender, parties, item.instrumentId)}
            onDone={onChanged}
          />
        </span>
      )}
    </div>
  );
}

const WINDOWS = ["day", "week", "month"] as const;
/** Not a context path: those carry no `*`. */
const ANYWHERE = "*";
const NO_LIMITS = { amount: "", count: "" };

function LinkForm({
  parties,
  rails,
  contexts,
  way,
  onChanged,
}: {
  parties: Parties;
  rails: PaymentRail[];
  contexts: string[];
  way: SignInWay;
  onChanged: () => void;
}) {
  const [railId, setRailId] = useState(rails[0]!.rail);
  const rail = rails.find((r) => r.rail === railId) ?? rails[0]!;
  const [label, setLabel] = useState("");
  // Chosen by the member, never filled in: "" is not chosen yet.
  const [context, setContext] = useState("");
  const [form, setForm] = useState<LimitsForm>({
    currency: rails[0]!.currencies[0] ?? "USD",
    perPayment: "",
    day: NO_LIMITS,
    week: NO_LIMITS,
    month: NO_LIMITS,
  });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [elsewhere, setElsewhere] = useState<OtherAppRedirectError | null>(null);
  const [consent, setConsent] = useState<ConsentRequiredError | null>(null);
  const [done, setDone] = useState<PaymentInstrument | null>(null);

  const start = async () => {
    setError(null);
    setElsewhere(null);
    setConsent(null);
    setDone(null);
    const name = label.trim();
    if (name === "" || name.length > 64) return setError("Give the account a name of at most 64 characters.");
    if (context === "") return setError("Choose where it may be used.");
    const read = limitsOf(form);
    if ("problem" in read) return setError(read.problem);
    setBusy(true);
    await runMutation(
      async () => {
        try {
          setDone(
            await linkAccount(
              managerSender,
              parties,
              {
                label: name,
                railId: rail.rail,
                scope: context === ANYWHERE ? { kind: "vta" } : { kind: "contextTree", path: context },
                policy: { lines: [read.limits] },
              },
              way,
            ),
          );
        } catch (e) {
          if (e instanceof OtherAppRedirectError) setElsewhere(e);
          throw e;
        }
      },
      { onConsent: setConsent, onError: setError },
    );
    setBusy(false);
    onChanged();
  };

  return (
    <div style={{ display: "grid", gap: 10 }}>
      {rails.length > 1 && (
        <label style={row}>
          Provider
          <select
            aria-label="Provider"
            style={{ ...input, width: "auto" }}
            value={rail.rail}
            onChange={(e) => {
              const next = rails.find((r) => r.rail === e.target.value)!;
              setRailId(next.rail);
              setForm((f) => ({ ...f, currency: next.currencies[0] ?? f.currency }));
            }}
          >
            {rails.map((r) => (
              <option key={r.rail} value={r.rail}>
                {r.rail}
              </option>
            ))}
          </select>
        </label>
      )}
      {rail.testMode && <Note tone="accent">This provider is in test mode: no money moves.</Note>}
      <label style={row}>
        Name
        <input aria-label="Name" style={{ ...input, width: 220 }} value={label} onChange={(e) => setLabel(e.target.value)} />
      </label>
      <label style={row}>
        Where it may be used
        <select aria-label="Where it may be used" style={{ ...input, width: "auto" }} value={context} onChange={(e) => setContext(e.target.value)}>
          <option value="">Choose…</option>
          {contexts.map((id) => (
            <option key={id} value={id}>
              {id} and beneath it
            </option>
          ))}
          <option value={ANYWHERE}>Anywhere at your agent</option>
        </select>
      </label>
      <label style={row}>
        Most for one payment
        <input
          aria-label="Most for one payment"
          inputMode="decimal"
          style={input}
          value={form.perPayment}
          onChange={(e) => setForm({ ...form, perPayment: e.target.value })}
        />
        <select
          aria-label="Currency"
          style={{ ...input, width: "auto" }}
          value={form.currency}
          onChange={(e) => setForm({ ...form, currency: e.target.value })}
        >
          {rail.currencies.map((code) => (
            <option key={code}>{code}</option>
          ))}
        </select>
      </label>
      {WINDOWS.map((w) => (
        <div key={w} style={row}>
          In a {w}, at most
          <input
            aria-label={`Most in a ${w}`}
            inputMode="decimal"
            style={input}
            value={form[w].amount}
            onChange={(e) => setForm({ ...form, [w]: { ...form[w], amount: e.target.value } })}
          />
          {form.currency}, in at most
          <input
            aria-label={`Payments in a ${w}`}
            inputMode="numeric"
            style={{ ...input, width: 70 }}
            value={form[w].count}
            onChange={(e) => setForm({ ...form, [w]: { ...form[w], count: e.target.value } })}
          />
          payments
        </div>
      ))}
      <div>
        <Button kind="primary" disabled={busy} onClick={() => void start()}>
          {busy ? "Waiting for you at the provider…" : "Link an account"}
        </Button>
      </div>
      {error && <Note tone="danger">{error}</Note>}
      {elsewhere && (
        <Note tone="warn">
          {elsewhere.redirectUri && (
            <>
              It sends you back to <code>{elsewhere.redirectUri}</code>.{" "}
            </>
          )}
          To link here, whoever runs your agent registers{" "}
          <code>{way.redirectUri}</code> with the provider and adds it to the agent's list (<code>[payments.link] redirect_uris</code>). Until then, link from that
          app or with <code>pnm payments cards enrol</code>.
        </Note>
      )}
      {consent && <ConsentCeremony pending={consent} />}
      {done && (
        <Note tone="accent">
          {done.label}: {done.status === "active" ? "linked and ready." : `${INSTRUMENT_WORDS[done.status]}. Refresh in a moment.`}
        </Note>
      )}
    </div>
  );
}

export function PaymentsPane({
  parties,
  contexts,
  way = chromeIdentity("payments"),
}: {
  parties: Parties;
  contexts: string[];
  /** How the provider's page is opened; a test stands it in. */
  way?: SignInWay | null;
}) {
  const rails = useAsync(() => paymentsProviders(managerSender, parties), [parties]);
  const list = useAsync(() => paymentsInstrumentsList(managerSender, parties), [parties]);
  const usable = linkRails(rails.data ?? []);

  return (
    <div style={{ display: "grid", gap: 14 }}>
      <Panel title="Payment accounts" description="What your agent can pay with, within the limits you set.">
        {list.error && <LoadError what="your payment accounts" error={list.error} />}
        {!list.data && !list.error && <Loading what="your payment accounts" />}
        {list.data?.length === 0 && <Empty>None yet.</Empty>}
        {list.data?.map((i) => (
          <InstrumentRow
            key={i.instrumentId}
            parties={parties}
            item={i}
            way={isLinked(i, rails.data ?? []) ? way : null}
            onChanged={list.reload}
          />
        ))}
        <div>
          <Button onClick={list.reload}>Refresh</Button>
        </div>
      </Panel>
      <Panel
        title="Link an account"
        description="You approve at the provider, in its own window. Your cards stay there: neither this wallet nor your agent sees a card number. Agents still ask you before each payment unless you let one spend by itself."
      >
        {rails.error && <LoadError what="its payment providers" error={rails.error} />}
        {!rails.data && !rails.error && <Loading what="its payment providers" />}
        {rails.data && usable.length === 0 && (
          <Empty>Your agent has no provider ready that links an account. Whoever runs it sets one up.</Empty>
        )}
        {usable.length > 0 && !way && <Empty>This browser cannot open a sign-in window.</Empty>}
        {usable.length > 0 && way && (
          <LinkForm parties={parties} rails={usable} contexts={contexts} way={way} onChanged={list.reload} />
        )}
      </Panel>
    </div>
  );
}
