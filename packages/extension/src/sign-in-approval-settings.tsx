/// <reference types="chrome" />

// Settings → Advanced → "Sign-in approval": how this browser approves wallet
// sign-ins at each agent it is connected to, and changing that.
//
// The kinds are the agent's UV key kinds for this device: a passkey
// (`prfSealedKey`), a PIN the agent checks (`vtaPin`), or the person's phone
// (`remoteApprover`). Changing any of them needs the current one's approval
// (the agent refuses a replacement the transport key alone asks for): away
// from a PIN, the current PIN, counted against the same lock as a sign-in;
// away from the passkey, a passkey ceremony run here whose PRF output opens
// the passkey's key to sign the approval; away from the phone, the phone
// itself: the agent asks it, this page shows the match code and a countdown,
// and polls until the phone answers, the request lapses, or the person
// cancels (`uv-remote-change.ts`, bounded). If the phone cannot be asked, the
// page says how to start over instead. Everything goes through the background
// to the offscreen document (`RUNTIME_UV_SETTINGS`); a PIN is sent once per
// change and kept in this page's state only until the change is sent.

import { useEffect, useRef, useState } from "react";

import {
  RUNTIME_UV_SETTINGS,
  type RuntimeUvSettingsResponse,
  type SignInUvApproverView,
  type SignInUvMethod,
  type UvSettingsAgent,
  type UvSettingsOp,
} from "./bridge-protocol.js";
import { sendToBackground } from "./send-message.js";
import {
  DEVICE_UV_REFUSAL_MESSAGES,
  UV_APPROVER_HELP,
  UV_CHANGE_FROM_PHONE_HELP,
  UV_REMOTE_CHANGE_FALLBACK,
} from "./sign-in-uv-messages.js";
import { runRemoteChange, type RemoteChangePending, type RemoteSleep } from "./uv-remote-change.js";
import { runSignInApprovalCeremony, PrfUnlockError } from "./webauthn-prf-unlock.js";
import { base64url } from "@openvtc/vti-didcomm-js";

const PIN_MIN = 6;

export type UvSettingsSend = (op: UvSettingsOp) => Promise<RuntimeUvSettingsResponse>;

const defaultSend: UvSettingsSend = (op) =>
  sendToBackground<RuntimeUvSettingsResponse>({ type: RUNTIME_UV_SETTINGS, ...op });

/** Run the wallet passkey's sign-in ceremony; its PRF output. Injected for
 *  tests. */
export type UvSettingsPasskey = () => Promise<Uint8Array>;

// The key-change decision carries no passkey evidence, so the ceremony's
// challenge binds nothing the agent checks: what matters is the PRF output,
// which only a user-verified gesture on this passkey yields. A fresh random
// challenge keeps the assertion from being replayable as anything else.
const defaultPasskey: UvSettingsPasskey = async () =>
  (await runSignInApprovalCeremony(chrome.runtime.id, base64url.encode(crypto.getRandomValues(new Uint8Array(32)))))
    .prfOutput;

export const METHOD_LABEL: Readonly<Record<SignInUvMethod, string>> = {
  prfSealedKey: "Passkey",
  vtaPin: "PIN",
  remoteApprover: "Your phone",
};

const box: React.CSSProperties = {
  marginTop: 16,
  padding: 14,
  border: "1px solid var(--w-line)",
  borderRadius: 8,
  background: "var(--w-surface)",
};
const input: React.CSSProperties = {
  width: "100%",
  boxSizing: "border-box",
  padding: "7px 10px",
  background: "var(--w-ground)",
  color: "var(--w-text)",
  border: "1px solid var(--w-line)",
  borderRadius: 6,
  fontSize: 13,
};
const smallButton: React.CSSProperties = {
  padding: "6px 12px",
  background: "none",
  color: "var(--w-accent)",
  border: "1px solid var(--w-line)",
  borderRadius: 6,
  cursor: "pointer",
  fontSize: 12,
  fontWeight: 600,
};

/** A refusal in words: a wrong PIN with the tries left, or the lock. */
export function refusalText(res: Extract<RuntimeUvSettingsResponse, { ok: false }>): string {
  if (res.code === "uvPinWrong") {
    const left = res.attemptsRemaining;
    return left === undefined
      ? "Wrong PIN."
      : `Wrong PIN. ${left === 1 ? "1 try" : `${left} tries`} left before it locks.`;
  }
  if (res.code === "uvKeyLocked") {
    return res.lockedUntil !== undefined
      ? `Too many wrong PINs. Locked until ${new Date(res.lockedUntil).toLocaleString()}.`
      : "Too many wrong PINs. Try again later.";
  }
  return (res.code && DEVICE_UV_REFUSAL_MESSAGES[res.code]) ?? res.error;
}

/** Codes the phone-approved change says in its own words; anything else gets
 *  the fallback (start over through an administrator). */
const REMOTE_OWN_WORDS: ReadonlySet<string> = new Set([
  "uvKeyChangeDeclined",
  "uvKeyChangeExpired",
  "uvKeyChangeTooMany",
  "uvKeyChangeBusy",
  "uvApproverNotPermitted",
  "sign-in/pin-too-short",
  "sign-in/uv-change-not-pending",
]);

/** A refused phone-approved change, in words, with the way out when the
 *  phone could not be asked at all. */
export function remoteRefusalText(res: Extract<RuntimeUvSettingsResponse, { ok: false }>): string {
  if (res.code && REMOTE_OWN_WORDS.has(res.code)) return DEVICE_UV_REFUSAL_MESSAGES[res.code] ?? res.error;
  return UV_REMOTE_CHANGE_FALLBACK;
}

/** `m:ss` left until `expiresAt` (epoch ms). */
export function countdownText(expiresAt: number, now: number): string {
  const s = Math.max(0, Math.ceil((expiresAt - now) / 1000));
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
}

type Waiting = { vtaDid: string } & RemoteChangePending;

type Editing =
  | { vtaDid: string; to: "vtaPin" }
  /** From a PIN only: the first approval sets up a passkey by itself. */
  | { vtaDid: string; to: "prfSealedKey" }
  | { vtaDid: string; to: "remoteApprover"; approvers?: SignInUvApproverView[]; error?: string };

export function SignInApprovalSettings({
  send = defaultSend,
  passkey = defaultPasskey,
  sleep,
}: {
  send?: UvSettingsSend;
  passkey?: UvSettingsPasskey;
  /** The wait between polls of a phone-approved change. Injected for tests. */
  sleep?: RemoteSleep;
}) {
  const [agents, setAgents] = useState<UvSettingsAgent[] | undefined>();
  const [loadError, setLoadError] = useState<string | undefined>();
  const [editing, setEditing] = useState<Editing | undefined>();
  const [currentPin, setCurrentPin] = useState("");
  const [newPin, setNewPin] = useState("");
  const [newPinAgain, setNewPinAgain] = useState("");
  const [approver, setApprover] = useState("");
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState<{ tone: "ok" | "danger"; text: string } | undefined>();
  const [waiting, setWaiting] = useState<Waiting | undefined>();
  const [clock, setClock] = useState(() => Date.now());
  const abort = useRef<AbortController | undefined>(undefined);

  // Leaving the page stops waiting on the phone.
  useEffect(() => () => abort.current?.abort(), []);

  // The countdown beside the match code.
  const ticking = waiting?.expiresAt !== undefined;
  useEffect(() => {
    if (!ticking) return;
    setClock(Date.now());
    const t = setInterval(() => setClock(Date.now()), 1000);
    return () => clearInterval(t);
  }, [ticking]);

  useEffect(() => {
    void (async () => {
      const res = await send({ op: "status" }).catch((e: unknown) => ({
        ok: false as const,
        error: e instanceof Error ? e.message : String(e),
      }));
      if (res.ok && res.result.op === "status") setAgents(res.result.agents);
      else if (!res.ok) setLoadError(res.error);
    })();
  }, [send]);

  const clear = () => {
    setCurrentPin("");
    setNewPin("");
    setNewPinAgain("");
    setApprover("");
  };

  const start = async (e: Editing) => {
    clear();
    setStatus(undefined);
    setEditing(e);
    if (e.to !== "remoteApprover") return;
    const res = await send({ op: "approvers", vtaDid: e.vtaDid }).catch((err: unknown) => ({
      ok: false as const,
      error: err instanceof Error ? err.message : String(err),
    }));
    const approvers = res.ok && res.result.op === "approvers" ? res.result.approvers : [];
    if (approvers.length === 1) setApprover(approvers[0]!.did);
    setEditing({ ...e, approvers, ...(res.ok ? {} : { error: res.error }) });
  };

  const changed = (next: UvSettingsAgent, to: Editing["to"], fromPin: boolean) => {
    setAgents((list) => list?.map((a) => (a.vtaDid === next.vtaDid ? next : a)));
    setStatus({
      tone: "ok",
      text:
        to === "vtaPin"
          ? fromPin ? "PIN changed." : "PIN set."
          : to === "prfSealedKey" ? "Your passkey approves sign-ins now." : "Your phone approves sign-ins now.",
    });
    setEditing(undefined);
  };

  /** Away from the phone: the phone approves. Ask it and wait, bounded. */
  const submitRemote = async (agent: UvSettingsAgent, to: Exclude<Editing["to"], "prfSealedKey">, pinNow: string, approverNow: string) => {
    const ctrl = new AbortController();
    abort.current = ctrl;
    setWaiting({ vtaDid: agent.vtaDid });
    try {
      const outcome = await runRemoteChange({
        send,
        start:
          to === "vtaPin"
            ? { op: "remote-change-start", vtaDid: agent.vtaDid, to, newPin: pinNow }
            : { op: "remote-change-start", vtaDid: agent.vtaDid, to, approver: approverNow },
        onPending: (p) => {
          if (!ctrl.signal.aborted) setWaiting({ vtaDid: agent.vtaDid, ...p });
        },
        signal: ctrl.signal,
        ...(sleep ? { sleep } : {}),
      });
      switch (outcome.kind) {
        case "done":
          changed(outcome.agent, to, false);
          return;
        case "cancelled":
          setStatus({ tone: "danger", text: "Cancelled. Nothing was changed. If your phone still shows the request, decline it." });
          return;
        case "timeout":
          setStatus({ tone: "danger", text: "Your phone didn't approve in time. Nothing was changed." });
          return;
        case "failed":
          setStatus({ tone: "danger", text: remoteRefusalText(outcome.res) });
          return;
      }
    } finally {
      if (abort.current === ctrl) abort.current = undefined;
      setWaiting(undefined);
    }
  };

  const submit = async (agent: UvSettingsAgent) => {
    if (!editing) return;
    const fromPin = agent.method === "vtaPin";
    const fromPasskey = agent.method === "prfSealedKey";
    const pinNow = newPin;
    const approverNow = approver;
    const pinThen = currentPin;
    clear();
    setBusy(true);
    setStatus(undefined);
    try {
      if (agent.method === "remoteApprover" && editing.to !== "prfSealedKey") {
        await submitRemote(agent, editing.to, pinNow, approverNow);
        return;
      }
      if (editing.to === "prfSealedKey") {
        const output = await passkey();
        const op: UvSettingsOp = {
          op: "use-passkey",
          vtaDid: agent.vtaDid,
          prfOutputB64u: base64url.encode(output),
          currentPin: pinThen,
        };
        output.fill(0);
        const res = await send(op);
        if (!res.ok) setStatus({ tone: "danger", text: refusalText(res) });
        else if (res.result.op === "use-passkey") changed(res.result.agent, "prfSealedKey", true);
        return;
      }
      // Away from the passkey: the passkey approves, here and now.
      let prfOutputB64u: string | undefined;
      if (fromPasskey) {
        try {
          prfOutputB64u = base64url.encode(await passkey());
        } catch (e) {
          setStatus({
            tone: "danger",
            text:
              e instanceof PrfUnlockError && e.reason === "cancelled"
                ? "Your agent needs your current passkey to approve this change."
                : `Your passkey couldn't approve this change here. Try again. If it is gone: ${UV_CHANGE_FROM_PHONE_HELP}`,
          });
          return;
        }
      }
      const approval = {
        ...(fromPin ? { currentPin: pinThen } : {}),
        ...(prfOutputB64u ? { prfOutputB64u } : {}),
      };
      const op: UvSettingsOp =
        editing.to === "vtaPin"
          ? { op: "use-pin", vtaDid: agent.vtaDid, newPin: pinNow, ...approval }
          : { op: "use-phone", vtaDid: agent.vtaDid, approver: approverNow, ...approval };
      const res = await send(op);
      if (!res.ok) {
        setStatus({ tone: "danger", text: refusalText(res) });
        return;
      }
      if (res.result.op === "use-pin" || res.result.op === "use-phone") changed(res.result.agent, editing.to, fromPin);
    } catch (e) {
      setStatus({ tone: "danger", text: e instanceof Error ? e.message : String(e) });
    } finally {
      setBusy(false);
    }
  };

  return (
    <div style={box} data-testid="sign-in-approval">
      <strong style={{ fontSize: 14, color: "var(--w-text)" }}>Sign-in approval</strong>
      <div style={{ marginTop: 8, fontSize: 12, color: "var(--w-muted)", lineHeight: 1.5 }}>
        How this browser approves a website sign-in at each of your agents: a passkey, a PIN your
        agent checks, or your phone. Without a passkey that works here, choose a PIN or your phone.
      </div>
      {loadError && (
        <div style={{ marginTop: 8, fontSize: 12, color: "var(--w-danger)" }}>{loadError}</div>
      )}
      {agents?.length === 0 && (
        <div style={{ marginTop: 8, fontSize: 12, color: "var(--w-muted)" }}>
          Connect to an agent first.
        </div>
      )}
      {agents?.map((agent) => {
        const open = editing?.vtaDid === agent.vtaDid ? editing : undefined;
        const fromPin = agent.method === "vtaPin";
        const pinOk = newPin.normalize("NFC").length >= PIN_MIN && newPin === newPinAgain;
        const ready =
          !busy &&
          (!fromPin || currentPin.length > 0) &&
          (open?.to === "vtaPin" ? pinOk : open?.to === "prfSealedKey" || approver.length > 0);
        return (
          <div
            key={agent.vtaDid}
            data-testid="uv-agent"
            style={{ marginTop: 12, paddingTop: 10, borderTop: "1px solid var(--w-line)" }}
          >
            <code style={{ fontSize: 11, color: "var(--w-muted)", wordBreak: "break-all" }}>
              {agent.vtaDid}
            </code>
            <div data-testid="uv-method" style={{ marginTop: 4, fontSize: 13, color: "var(--w-text)" }}>
              {agent.method ? METHOD_LABEL[agent.method] : "Not set up. Your first sign-in approval sets it up."}
              {agent.approver && (
                <code style={{ marginLeft: 6, fontSize: 11, color: "var(--w-muted)", wordBreak: "break-all" }}>
                  {agent.approver}
                </code>
              )}
            </div>
            {!open && agent.method === "remoteApprover" && (
              <small
                data-testid="uv-change-by-phone"
                style={{ display: "block", marginTop: 8, color: "var(--w-muted)", lineHeight: 1.5 }}
              >
                Your phone approves any change to this. If you no longer have it: {UV_CHANGE_FROM_PHONE_HELP}
              </small>
            )}
            {!open && (
              <div style={{ display: "flex", gap: 8, marginTop: 8, flexWrap: "wrap" }}>
                <button
                  type="button"
                  data-testid="uv-to-pin"
                  style={smallButton}
                  onClick={() => void start({ vtaDid: agent.vtaDid, to: "vtaPin" })}
                >
                  {fromPin ? "Change PIN" : "Switch to PIN"}
                </button>
                {fromPin && (
                  <button
                    type="button"
                    data-testid="uv-to-passkey"
                    style={smallButton}
                    onClick={() => void start({ vtaDid: agent.vtaDid, to: "prfSealedKey" })}
                  >
                    Switch to passkey
                  </button>
                )}
                <button
                  type="button"
                  data-testid="uv-to-phone"
                  style={smallButton}
                  onClick={() => void start({ vtaDid: agent.vtaDid, to: "remoteApprover" })}
                >
                  {agent.method === "remoteApprover" ? "Use a different phone" : "Switch to phone approval"}
                </button>
              </div>
            )}
            {open && (
              <div style={{ display: "grid", gap: 6, marginTop: 8, maxWidth: 360 }}>
                {fromPin && (
                  <input
                    type="password"
                    data-testid="current-pin"
                    placeholder="Current PIN"
                    autoComplete="off"
                    style={input}
                    value={currentPin}
                    onChange={(e) => setCurrentPin(e.target.value)}
                  />
                )}
                {open.to === "vtaPin" ? (
                  <>
                    <input
                      type="password"
                      data-testid="new-pin"
                      placeholder={`New PIN (${PIN_MIN} or more characters)`}
                      autoComplete="off"
                      style={input}
                      value={newPin}
                      onChange={(e) => setNewPin(e.target.value)}
                    />
                    <input
                      type="password"
                      data-testid="new-pin-again"
                      placeholder="New PIN again"
                      autoComplete="off"
                      style={input}
                      value={newPinAgain}
                      onChange={(e) => setNewPinAgain(e.target.value)}
                    />
                    {newPinAgain.length > 0 && newPin !== newPinAgain && (
                      <small style={{ color: "var(--w-danger)" }}>The two PINs don't match.</small>
                    )}
                  </>
                ) : open.to === "prfSealedKey" ? null : open.approvers === undefined ? (
                  <small style={{ color: "var(--w-muted)" }}>Asking your agent for your phone…</small>
                ) : open.approvers.length === 0 ? (
                  <small data-testid="no-phones" style={{ color: "var(--w-warn)", lineHeight: 1.5 }}>
                    {UV_APPROVER_HELP}
                    {open.error ? ` (${open.error})` : ""}
                  </small>
                ) : (
                  open.approvers.map((a) => (
                    <label key={a.did} style={{ display: "flex", gap: 8, alignItems: "center", fontSize: 13 }}>
                      <input
                        type="radio"
                        name={`approver-${agent.vtaDid}`}
                        data-testid="approver"
                        checked={approver === a.did}
                        onChange={() => setApprover(a.did)}
                      />
                      <span>
                        {a.displayName ?? "Phone"}{" "}
                        <code style={{ fontSize: 11, color: "var(--w-muted)" }}>{a.did}</code>
                      </span>
                    </label>
                  ))
                )}
                <div style={{ display: "flex", gap: 8, marginTop: 4 }}>
                  <button
                    type="button"
                    data-testid="uv-save"
                    disabled={!ready}
                    style={{ ...smallButton, opacity: ready ? 1 : 0.5 }}
                    onClick={() => void submit(agent)}
                  >
                    {busy
                      ? "Working…"
                      : `${open.to === "vtaPin" ? "Save PIN" : open.to === "prfSealedKey" ? "Use passkey" : "Use this phone"}${
                          agent.method === "prfSealedKey"
                            ? " (approve with passkey)"
                            : agent.method === "remoteApprover"
                              ? " (approve on your phone)"
                              : ""
                        }`}
                  </button>
                  <button
                    type="button"
                    data-testid="uv-cancel"
                    disabled={busy}
                    style={smallButton}
                    onClick={() => {
                      clear();
                      setEditing(undefined);
                    }}
                  >
                    Cancel
                  </button>
                </div>
                {waiting?.vtaDid === agent.vtaDid && (
                  <div
                    data-testid="uv-remote-wait"
                    role="status"
                    style={{ marginTop: 6, padding: 10, border: "1px solid var(--w-line)", borderRadius: 6 }}
                  >
                    <div style={{ fontSize: 13, color: "var(--w-text)" }}>
                      {waiting.matchCode !== undefined
                        ? "Approve on your phone; check the code matches."
                        : "Asking your phone…"}
                    </div>
                    {waiting.matchCode !== undefined && (
                      <div
                        data-testid="uv-match-code"
                        style={{ marginTop: 6, fontSize: 22, fontWeight: 700, letterSpacing: 4, color: "var(--w-text)" }}
                      >
                        {waiting.matchCode}
                      </div>
                    )}
                    {waiting.expiresAt !== undefined && (
                      <small data-testid="uv-countdown" style={{ display: "block", color: "var(--w-muted)" }}>
                        Expires in {countdownText(waiting.expiresAt, clock)}
                      </small>
                    )}
                    <button
                      type="button"
                      data-testid="uv-remote-cancel"
                      style={{ ...smallButton, marginTop: 6 }}
                      onClick={() => abort.current?.abort()}
                    >
                      Stop waiting
                    </button>
                  </div>
                )}
              </div>
            )}
          </div>
        );
      })}
      {status && (
        <div
          data-testid="uv-status"
          style={{ marginTop: 10, fontSize: 12, color: status.tone === "ok" ? "var(--w-ok)" : "var(--w-danger)" }}
        >
          {status.text}
        </div>
      )}
    </div>
  );
}
