// What to do when a calendar provider, or a way in to it, is not offered
// (VTI-CAL-132) — and what a principal needs to know on the way in.
//
// `vta/calendar/connectors/providers/list/0.2` answers **why** — `reason` for a
// provider and `notOffered[]` for a way in — and nothing else of the operator's
// configuration. This module turns each reason into the exact fix: for the
// **operator** (the Google Cloud or Microsoft Entra steps and the TOML to add)
// and, where the fix is theirs, for the **principal**.
//
// The texts are the reference client's, word for word:
// verifiable-trust-infrastructure `vta-cli-common/src/commands/calendar_connector_help.rs`
// (`operator_fix`, `user_fix`, `USER_*`) and `calendar_connectors.rs`
// (`SHARED_ACCOUNT_NOTICE`). `tests/calendar.connector-help.mjs` pins them. Keep
// the two in step: an operator handed a block by `pnm` and one by this console
// must read the same thing.

import type {
  VtaCalendarConnectorNotOfferedReason as Reason,
  VtaCalendarConnectorProviderOffer as Offer,
} from "../specs/vta/calendar/connectors/providers/list/0.2/payload.js";

/** The loopback redirect pnm and this console's tab catcher use (any port; RFC 8252 §7.3). */
export const LOOPBACK_REDIRECT = "http://127.0.0.1/callback";

/** The browser extension's redirect, with its id left for the operator to fill in. */
export const EXTENSION_REDIRECT = "https://<extension-id>.chromiumapp.org/connectors";

/** What a provider is called to a person. */
function named(provider: string): string {
  switch (provider) {
    case "google":
      return "Google Calendar";
    case "microsoft":
      return "Microsoft (Outlook.com, Microsoft 365)";
    case "caldav":
      return "CalDAV (iCloud, Fastmail, Nextcloud)";
    case "icsBusy":
      return "Busy time from a private iCal address";
    default:
      return "This provider";
  }
}

const GOOGLE_PROJECT = `In the Google Cloud console (https://console.cloud.google.com):
  1. Create or pick a project; APIs & Services -> Library -> enable the Google Calendar API.
  2. APIs & Services -> OAuth consent screen: External; add the scopes
       https://www.googleapis.com/auth/calendar.app.created
       https://www.googleapis.com/auth/calendar.freebusy
     then publish it, or add each user as a test user.`;

const GOOGLE_DESKTOP = `  3. APIs & Services -> Credentials -> Create credentials -> OAuth client ID ->
     Application type: Desktop app (for pnm, which listens on a loopback port).
  4. Add it to the VTA's config and restart the VTA:

[[calendar.connectors.google.clients]]
client_id = "<id>.apps.googleusercontent.com"
client_secret = "<secret>"
redirect_uris = ["http://127.0.0.1/callback"]`;

const GOOGLE_WEB = `  3. APIs & Services -> Credentials -> Create credentials -> OAuth client ID ->
     Application type: Web application; Authorised redirect URI:
       https://<extension-id>.chromiumapp.org/connectors
     (the browser extension's id, as its Chrome Web Store item shows it).
  4. Add it to the VTA's config and restart the VTA:

[[calendar.connectors.google.clients]]
client_id = "<id>.apps.googleusercontent.com"
client_secret = "<secret>"
redirect_uris = ["https://<extension-id>.chromiumapp.org/connectors"]`;

const ENTRA_APP = `In Microsoft Entra ID (https://entra.microsoft.com) -> App registrations -> New registration:
  1. Supported account types: accounts in any organizational directory and personal
     Microsoft accounts (tenant "common").
  2. API permissions -> Add -> Microsoft Graph -> Delegated: Calendars.ReadWrite and
     offline_access.`;

const ENTRA_LOOPBACK = `  Authentication -> Add a platform -> Mobile and desktop applications -> custom redirect URI
       http://127.0.0.1/callback
  (Microsoft matches a loopback address on any port).`;

// Not "Single-page application": Entra lets an SPA-platform code be redeemed only
// by a cross-origin browser request (AADSTS9002327), and the VTA redeems it
// server-side. Not "Web": that needs a client secret. A public client with PKCE.
const ENTRA_EXTENSION = `  Authentication -> Mobile and desktop applications -> Add a custom redirect URI
       https://<extension-id>.chromiumapp.org/connectors
  (the browser extension's id, as its Chrome Web Store item shows it; a public client:
  no secret, PKCE).`;

const ENTRA_DEVICE = `  Authentication -> Advanced settings -> Allow public client flows: Yes -> Save.`;

const MICROSOFT_TOML = `[[calendar.connectors.microsoft.clients]]
client_id = "<application (client) id>"
tenant = "common"
redirect_uris = ["http://127.0.0.1/callback", "https://<extension-id>.chromiumapp.org/connectors"]
device_code = true`;

/**
 * The operator's fix for `reason`, for `provider` — and, for
 * `redirectNotRegistered`, the kind of redirect address no client admits.
 * `null` where the fix is not the operator's (`deviceCodeUnsupported`).
 * The same text as pnm's `operator_fix`; {@link withExtensionId} fills in this
 * console's own id.
 */
export function operatorFix(provider: string, reason: Reason | string, redirectKind?: string): string | null {
  const name = named(provider);
  if (reason === "noClient" && provider === "google") {
    return `${name} is not offered: no OAuth client is configured for it, and this VTA's software ships none.\n${GOOGLE_PROJECT}\n${GOOGLE_DESKTOP}`;
  }
  if (reason === "noClient" && provider === "microsoft") {
    return (
      `${name} is not offered: no OAuth client is configured for it, and this VTA's software ships none.\n${ENTRA_APP}\n` +
      `  3. ${ENTRA_LOOPBACK.trimStart()}\n  4. ${ENTRA_DEVICE.trimStart()}\n  5. Add it to the VTA's config and restart the VTA:\n\n${MICROSOFT_TOML}`
    );
  }
  if (reason === "builtinOff") {
    return (
      `${name} is not offered: this VTA's software ships a client for it, but the operator turned built-in clients off and configured none of its own.\n` +
      `Either turn them back on in the VTA's config and restart the VTA:\n\n[calendar.connectors]\nbuiltin_clients = true\n\n` +
      `or configure the operator's own client:\n\n${operatorFix(provider, "noClient") ?? ""}`
    );
  }
  if (reason === "redirectNotRegistered" && provider === "google" && redirectKind === "extension") {
    return `No Google client admits the browser extension's redirect, so the extension cannot sign in to Google through this VTA.\n${GOOGLE_PROJECT}\n${GOOGLE_WEB}`;
  }
  if (reason === "redirectNotRegistered" && provider === "google") {
    return `No Google client admits a loopback redirect, so pnm cannot sign in to Google through a browser on this machine.\n${GOOGLE_PROJECT}\n${GOOGLE_DESKTOP}`;
  }
  if (reason === "redirectNotRegistered" && provider === "microsoft" && redirectKind === "extension") {
    return (
      `No Microsoft client admits the browser extension's redirect.\nIn Microsoft Entra ID -> App registrations -> the VTA's app:\n${ENTRA_EXTENSION}\n` +
      `then add "https://<extension-id>.chromiumapp.org/connectors" to that client's redirect_uris in the VTA's config and restart the VTA:\n\n${MICROSOFT_TOML}`
    );
  }
  if (reason === "redirectNotRegistered" && provider === "microsoft") {
    return (
      `No Microsoft client admits a loopback redirect, so pnm cannot sign in to Microsoft through a browser on this machine.\n` +
      `In Microsoft Entra ID -> App registrations -> the VTA's app:\n${ENTRA_LOOPBACK}\n` +
      `then add "http://127.0.0.1/callback" to that client's redirect_uris in the VTA's config and restart the VTA:\n\n${MICROSOFT_TOML}`
    );
  }
  if (reason === "deviceCodeDisabled") {
    return (
      `No Microsoft client is enabled for signing in with a code.\nIn Microsoft Entra ID -> App registrations -> the VTA's app:\n${ENTRA_DEVICE}\n` +
      `then set device_code = true on that client in the VTA's config and restart the VTA:\n\n${MICROSOFT_TOML}`
    );
  }
  if (reason === "disabledByOperator" && provider === "caldav") {
    return `${name} is turned off on this VTA. To offer it, set in the VTA's config and restart the VTA:\n\n[calendar.connectors]\ncaldav = true`;
  }
  if (reason === "disabledByOperator" && provider === "icsBusy") {
    return `${name} is turned off on this VTA. To offer it, set in the VTA's config and restart the VTA:\n\n[calendar.connectors]\nics_busy = true`;
  }
  if (reason === "unreachable") {
    const hosts =
      provider === "google"
        ? "oauth2.googleapis.com and www.googleapis.com"
        : provider === "microsoft"
          ? "login.microsoftonline.com and graph.microsoft.com"
          : "the server's host";
    return `The VTA cannot reach ${name}. Allow its egress to ${hosts}.`;
  }
  return null;
}

/**
 * What the principal can do about `reason`, where it is theirs — the first
 * sentence of pnm's `user_fix`, word for word; pnm then names its own command,
 * this console names the choice in its wizard.
 */
export function userFix(provider: string, reason: Reason | string): string | null {
  if (reason === "deviceCodeUnsupported") {
    return "Google has no sign-in with a code for calendars: sign in through a browser instead.";
  }
  if (reason === "deviceCodeDisabled" && provider === "microsoft") {
    return "Sign in through a browser on this machine instead.";
  }
  if (reason === "redirectNotRegistered" && provider === "microsoft") {
    return "Or sign in with a code, which needs no redirect, on any device.";
  }
  return null;
}

/** How to make an app-specific password, for a CalDAV account (pnm's `USER_APP_PASSWORD`). */
export const USER_APP_PASSWORD = `iCloud needs an app-specific password, never your Apple ID password: sign in at
https://account.apple.com -> Sign-In and Security -> App-Specific Passwords -> +.
Fastmail: Settings -> Privacy & Security -> Integrations -> New app password (CalDAV).
Nextcloud: Settings -> Security -> Devices & sessions -> Create new app password.`;

/** Where a calendar's private address in iCal format is found (pnm's `USER_PRIVATE_ICAL`). */
export const USER_PRIVATE_ICAL = `Google: calendar.google.com -> Settings -> your calendar -> Integrate calendar ->
  "Secret address in iCal format".
Outlook: Settings -> Calendar -> Shared calendars -> Publish a calendar -> Can view all
  details -> Publish -> the ICS link.
iCloud: Calendar -> the calendar's share button -> Public Calendar -> copy the webcal:// link.
The address reads the whole calendar: keep it secret. The VTA keeps only busy times.`;

/** What a device code asks of the principal (pnm's `USER_DEVICE_CODE`, for a
 *  console rather than a terminal, and without pnm's command line). */
export const USER_DEVICE_CODE = `Open the address shown (https://microsoft.com/devicelogin) on any device, sign in, and
enter the code shown. Enter it only at Microsoft's own address, and only because your own
console is showing it to you: whoever enters it grants their account to this VTA. If your
organisation forbids signing in with a code, sign in through a browser instead.`;

/** What VTI-CAL-131 asks a principal to know before a context is added to a
 *  connector (pnm's `SHARED_ACCOUNT_NOTICE`). */
export const SHARED_ACCOUNT_NOTICE =
  "The provider will hold this context's entries in the same account as the connector's other contexts — each in a calendar of its own, but in one account — so it can relate them to one another and to everything else it holds there. Use a separate connector, signed in to another account, to keep them apart.";

/** `text` with `<extension-id>` replaced by this extension's own id, when known. */
export function withExtensionId(text: string, extensionId: string | undefined): string {
  return extensionId ? text.split("<extension-id>").join(extensionId) : text;
}

/** One block of help for something not offered. */
export interface NotOfferedHelp {
  provider: string;
  reason: string;
  /** For a way in: which one (`authorizationCode` / `deviceCode`). Absent for the whole provider. */
  flow?: string;
  redirectKind?: string;
  /** The operator's fix, with this extension's id filled in. Null when there is none. */
  operator: string | null;
  /** What the principal can do instead. Null when there is nothing. */
  user: string | null;
}

/** The reason a whole provider is not offered, read from 0.2's `reason` or
 *  0.1's `unavailableBecause` (`notConfigured` is `noClient`). */
export function providerReason(offer: Pick<Offer, "available" | "reason" | "unavailableBecause">): string | null {
  if (offer.available) return null;
  const r = offer.reason ?? offer.unavailableBecause ?? "noClient";
  return r === "notConfigured" ? "noClient" : r;
}

/** The help for one provider offer — a block for the provider when it is not
 *  available, and one per way in it does not offer. As pnm's `offer_help`. */
export function offerHelp(offer: Offer, extensionId?: string): NotOfferedHelp[] {
  const out: NotOfferedHelp[] = [];
  const why = providerReason(offer);
  if (why) {
    const op = operatorFix(offer.provider, why);
    out.push({ provider: offer.provider, reason: why, operator: op && withExtensionId(op, extensionId), user: null });
  }
  for (const n of offer.notOffered ?? []) {
    const op = operatorFix(offer.provider, n.reason, n.redirectKind);
    const user = userFix(offer.provider, n.reason);
    if (op === null && user === null) continue;
    out.push({
      provider: offer.provider,
      reason: n.reason,
      flow: n.flow,
      ...(n.redirectKind ? { redirectKind: n.redirectKind } : {}),
      operator: op && withExtensionId(op, extensionId),
      user,
    });
  }
  return out;
}

/** A short message to send an operator, with the fix. */
export function shareWithOperator(help: NotOfferedHelp): string {
  return (
    `Hi — I'd like to connect ${named(help.provider)} to my agent (VTA), but it isn't offered ` +
    `(reason: ${help.reason}). Here is what the VTA's operator needs to do:\n\n${help.operator ?? ""}\n`
  );
}
