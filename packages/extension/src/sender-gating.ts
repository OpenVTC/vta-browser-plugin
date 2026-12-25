// Which extension context may send which runtime message.
//
// `chrome.runtime.onMessage` hands the background every message whose
// `sender.id` is this extension's — and every content script carries that id.
// A compromised renderer on any site the provider is registered on runs code
// in that content-script world, so `sender.id` cannot be the gate: it would
// let a page context release vault secrets, raise an approver prompt with words
// it chose and collect the passkey output, forge a wallet event, or settle a
// consent window.
//
// The rule, deny by default:
//
// - **A sender that is not an extension page** (its browser-set `sender.url` is
//   not under `chrome-extension://<id>/`) may send only the page-facing types —
//   exactly the content-script relay's table.
// - **The offscreen document's reports** (consent requests from the agent,
//   step-up consent, wallet events) are taken only from `offscreen.html`.
// - **A consent decision** is taken only from a `confirm.html` window.
//
// Pure, so it can be tested without a browser; `background.ts` supplies the
// extension's base URL and the page-facing set.

import {
  RUNTIME_APPROVAL_UV_OPEN,
  RUNTIME_CONSENT_RESULT,
  RUNTIME_DISCLOSURE_STEP_UP_CONSENT,
  RUNTIME_EMIT_WALLET_EVENT,
  RUNTIME_STEP_UP_CONSENT,
  RUNTIME_TASK_CONSENT,
} from "./bridge-protocol.js";

/** Messages only the offscreen document sends. */
export const OFFSCREEN_ONLY_TYPES: ReadonlySet<string> = new Set([
  RUNTIME_TASK_CONSENT,
  RUNTIME_STEP_UP_CONSENT,
  RUNTIME_DISCLOSURE_STEP_UP_CONSENT,
  RUNTIME_EMIT_WALLET_EVENT,
  // Opens the sign-in window for an approval's user verification: only the
  // offscreen document, which holds the flow, asks for one.
  RUNTIME_APPROVAL_UV_OPEN,
]);

export interface SenderLike {
  url?: string;
}

/** Why `sender` may not send a message of type `type`, or `null` when it may. */
export function senderRefusal(
  type: string | undefined,
  sender: SenderLike,
  ctx: { extensionBase: string; pageFacing: ReadonlySet<string> },
): string | null {
  const url = typeof sender.url === "string" ? sender.url : undefined;
  if (!url || !url.startsWith(ctx.extensionBase)) {
    return type !== undefined && ctx.pageFacing.has(type)
      ? null
      : `refusing ${type ?? "an untyped message"} from a page context (${url ?? "no url"})`;
  }
  if (type !== undefined && OFFSCREEN_ONLY_TYPES.has(type)) {
    return url === `${ctx.extensionBase}offscreen.html`
      ? null
      : `refusing ${type}: only the offscreen document sends it`;
  }
  if (type === RUNTIME_CONSENT_RESULT) {
    return url.startsWith(`${ctx.extensionBase}confirm.html`)
      ? null
      : `refusing ${type}: only a consent window sends it`;
  }
  return null;
}
