// The wallet's own window for choosing which of its identities at a community
// reads a step-up a `step-up` link names (VTI-LNK-129).
//
// The community answers the hand-off only to the step-up's subject, so the read
// is signed as one of the person's identities there. Where the wallet holds
// more than one, the person chooses before anything is sent: the wallet never
// tries them in turn, and never reads again as another after a refusal. Every
// name shown is the wallet's own record of the identity — nothing from the link
// or the community — and the community is shown by its DID.

import { useEffect, useState } from "react";

import { STEP_UP_IDENTITY_CHOICE_PREFIX, type StepUpIdentityChoiceView } from "./bridge-protocol.js";
import { Did } from "./ui.js";

const label: React.CSSProperties = {
  fontSize: 10.5,
  fontWeight: 700,
  letterSpacing: 0.6,
  textTransform: "uppercase",
  color: "var(--w-muted)",
  marginBottom: 4,
};

const choice: React.CSSProperties = {
  display: "block",
  width: "100%",
  textAlign: "left",
  border: "1px solid var(--w-line)",
  borderRadius: 6,
  padding: 10,
  background: "var(--w-raised)",
  color: "var(--w-text)",
  fontSize: 13,
  cursor: "pointer",
};

export function StepUpIdentityChoice({
  consentId,
  decide,
}: {
  consentId: string;
  /** `entryId` is the chosen identity's vault entry; `null` cancels. */
  decide: (entryId: string | null) => void;
}) {
  const [view, setView] = useState<StepUpIdentityChoiceView | null>(null);
  useEffect(() => {
    const key = `${STEP_UP_IDENTITY_CHOICE_PREFIX}${consentId}`;
    void chrome.storage.session.get(key).then((v: Record<string, unknown>) => {
      setView((v[key] as StepUpIdentityChoiceView) ?? null);
    });
  }, [consentId]);

  if (!view) return <div style={{ padding: 20, fontSize: 13 }}>Loading request…</div>;
  return (
    <div style={{ padding: 20, fontSize: 13, display: "grid", gap: 14 }}>
      <strong style={{ fontSize: 14 }}>Which of your identities is this step-up for?</strong>
      <p style={{ color: "var(--w-muted)", lineHeight: 1.45, margin: 0 }}>
        You opened a step-up link for a community where your wallet holds more than one identity. Choose
        the one that asked for this. The wallet reads the step-up as that identity only, and shows you
        what it is before you approve anything.
      </p>
      <div>
        <div style={label}>Community</div>
        <Did value={view.vtcDid} />
      </div>
      <div style={{ display: "grid", gap: 8 }} data-testid="step-up-identity-choices">
        {view.identities.map((i) => (
          <button key={i.entryId} style={choice} onClick={() => decide(i.entryId)}>
            {i.label}
          </button>
        ))}
      </div>
      <div style={{ display: "flex", justifyContent: "flex-end", marginTop: 8 }}>
        <button autoFocus onClick={() => decide(null)} style={{ padding: "8px 16px", fontSize: 13 }}>
          Cancel
        </button>
      </div>
    </div>
  );
}
