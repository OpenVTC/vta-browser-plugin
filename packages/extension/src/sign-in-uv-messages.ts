// What the wallet says about approving sign-ins with a PIN or the phone, where
// the sign-in flow and the options page both need the same words.

import {
  DEVICE_UV_PIN_WRONG,
  DEVICE_UV_KEY_LOCKED,
  DEVICE_UV_KEY_CHANGE_PROOF_REQUIRED,
  DEVICE_UV_KEY_CHANGE_PROOF_INVALID,
  DEVICE_UV_APPROVER_NOT_PERMITTED,
  DEVICE_UV_KEY_CHANGE_DECLINED,
  DEVICE_UV_KEY_CHANGE_EXPIRED,
  DEVICE_UV_KEY_CHANGE_TOO_MANY,
  DEVICE_UV_KEY_CHANGE_BUSY,
} from "@openvtc/pnm-core";

/** What it takes for a phone to approve for this browser: the agent lets only
 *  a phone its administrator designated. Said when none is listed and when one
 *  is refused. */
export const UV_APPROVER_HELP =
  "Your phone can't approve for this browser yet. Connect the OpenVTC app on your phone to the same agent, " +
  "then ask an administrator of the agent to make that phone this browser's approver.";

/** An id the agent made (`dev-<uuid>`). Anything else is not put into a command
 *  a person copies. */
const DEVICE_ID = /^[A-Za-z0-9_-]{1,64}$/;

/**
 * The way on for a browser that cannot approve its own change: connected again
 * it is a new device at the agent, which holds no approval key for it. The old
 * device is retired by whoever runs the agent, who may well be the reader.
 */
export function connectAgainHelp(deviceId?: string): string {
  const known = deviceId !== undefined && DEVICE_ID.test(deviceId);
  return (
    "Connect this browser to your agent again: in the wallet, choose “+ Add VTA” and enter the same agent. " +
    `Then disable the old device with \`pnm device disable ${known ? deviceId : "<device ID>"}\`` +
    (known ? "." : " (`pnm device list` shows its ID).") +
    " If someone else runs your agent, ask them to run it."
  );
}

/** The same, for a way of approving that cannot approve its own replacement
 *  (the phone; a passkey that is gone). */
export const UV_CHANGE_FROM_PHONE_HELP = connectAgainHelp();

/** What the member is told when their agent refused to change how this
 *  browser approves (`device/heartbeat`), by its code. Shared with the
 *  options page's "Sign-in approval" section. */
export const DEVICE_UV_REFUSAL_MESSAGES: Readonly<Record<string, string>> = {
  [DEVICE_UV_PIN_WRONG]: "Wrong PIN.",
  [DEVICE_UV_KEY_LOCKED]: "Too many wrong PINs. Try again later.",
  [DEVICE_UV_KEY_CHANGE_PROOF_REQUIRED]:
    "Your agent needs the way this browser approves now (your current PIN or passkey) to approve this change.",
  [DEVICE_UV_KEY_CHANGE_PROOF_INVALID]:
    `Your agent didn't accept the approval from the way this browser approves now. Try again. If it keeps failing: ${UV_CHANGE_FROM_PHONE_HELP}`,
  [DEVICE_UV_APPROVER_NOT_PERMITTED]: UV_APPROVER_HELP,
  [DEVICE_UV_KEY_CHANGE_DECLINED]: "Your phone declined this change. Nothing was changed.",
  [DEVICE_UV_KEY_CHANGE_EXPIRED]:
    "Your phone didn't approve in time. Nothing was changed. You can ask again in a minute.",
  [DEVICE_UV_KEY_CHANGE_TOO_MANY]:
    "Your phone already has two changes from this browser waiting. Answer them on your phone, or wait a few minutes for them to lapse, then try again.",
  [DEVICE_UV_KEY_CHANGE_BUSY]:
    "Your agent was already asking your phone about this change. Try again in a minute.",
};

/** The fallback when the phone could not be asked, or its approval was not
 *  accepted (an agent that cannot ask the phone, an approver no longer
 *  designated, a decision that did not verify). */
export const UV_REMOTE_CHANGE_FALLBACK =
  "Your agent couldn't get your phone's approval for this change. If you no longer have your phone, or this keeps " +
  `happening: ${UV_CHANGE_FROM_PHONE_HELP}`;

