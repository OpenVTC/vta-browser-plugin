// What a principal and an operator are told when a calendar provider, or a way
// in to it, is not offered (VTI-CAL-132), and before a context is added to a
// connector (VTI-CAL-131). The texts are pnm's, word for word — the reference
// client's `vta-cli-common/src/commands/calendar_connector_help.rs` — so the
// assertions below are pnm's own `vti_cal_132_*` tests, plus the strings both
// must carry exactly.

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  EXTENSION_REDIRECT,
  LOOPBACK_REDIRECT,
  SHARED_ACCOUNT_NOTICE,
  USER_APP_PASSWORD,
  USER_PRIVATE_ICAL,
  offerHelp,
  operatorFix,
  providerReason,
  shareWithOperator,
  userFix,
  withExtensionId,
} from "../dist/calendar/index.js";

test("each reason names its fix, as pnm's does (vti_cal_132_each_reason_names_its_fix)", () => {
  const g = operatorFix("google", "noClient");
  assert.ok(g.includes("Desktop app"), g);
  assert.ok(g.includes("[[calendar.connectors.google.clients]]"));
  assert.ok(g.includes(LOOPBACK_REDIRECT));
  assert.ok(g.includes("calendar.app.created") && g.includes("calendar.freebusy"));

  const m = operatorFix("microsoft", "noClient");
  for (const want of [
    "Entra",
    "Mobile and desktop applications",
    "Calendars.ReadWrite",
    "Allow public client flows",
    "[[calendar.connectors.microsoft.clients]]",
    "device_code = true",
    LOOPBACK_REDIRECT,
    EXTENSION_REDIRECT,
  ]) {
    assert.ok(m.includes(want), `${want}: ${m}`);
  }

  assert.ok(operatorFix("microsoft", "builtinOff").includes("builtin_clients = true"));

  const ext = operatorFix("google", "redirectNotRegistered", "extension");
  assert.ok(ext.includes("Web application") && ext.includes(EXTENSION_REDIRECT));
  const mext = operatorFix("microsoft", "redirectNotRegistered", "extension");
  assert.ok(mext.includes("Mobile and desktop applications -> Add a custom redirect URI") && mext.includes(EXTENSION_REDIRECT), mext);
  assert.ok(!mext.includes("Single-page") && !mext.includes("Web application"), "a public client: neither SPA nor Web");
  assert.ok(operatorFix("microsoft", "redirectNotRegistered", "loopback").includes("Mobile and desktop applications"));

  const dev = operatorFix("microsoft", "deviceCodeDisabled");
  assert.ok(dev.includes("Allow public client flows: Yes") && dev.includes("device_code = true"));
  assert.ok(operatorFix("caldav", "disabledByOperator").includes("caldav = true"));
  assert.ok(operatorFix("icsBusy", "disabledByOperator").includes("ics_busy = true"));
  assert.equal(operatorFix("google", "deviceCodeUnsupported"), null);
  assert.match(userFix("google", "deviceCodeUnsupported"), /no sign-in with a code for calendars/);
  assert.match(userFix("microsoft", "redirectNotRegistered"), /sign in with a code, which needs no redirect/);
});

test("the texts are pnm's, word for word", () => {
  // The headline sentence and the TOML block of each fix, as pnm prints them.
  assert.ok(
    operatorFix("google", "noClient").startsWith(
      "Google Calendar is not offered: no OAuth client is configured for it, and this VTA's software ships none.\nIn the Google Cloud console (https://console.cloud.google.com):\n",
    ),
  );
  assert.ok(
    operatorFix("microsoft", "noClient").endsWith(
      '[[calendar.connectors.microsoft.clients]]\nclient_id = "<application (client) id>"\ntenant = "common"\nredirect_uris = ["http://127.0.0.1/callback", "https://<extension-id>.chromiumapp.org/connectors"]\ndevice_code = true',
    ),
  );
  assert.equal(
    operatorFix("microsoft", "unreachable"),
    "The VTA cannot reach Microsoft (Outlook.com, Microsoft 365). Allow its egress to login.microsoftonline.com and graph.microsoft.com.",
  );
  assert.equal(
    SHARED_ACCOUNT_NOTICE,
    "The provider will hold this context's entries in the same account as the connector's other contexts — each in a calendar of its own, but in one account — so it can relate them to one another and to everything else it holds there. Use a separate connector, signed in to another account, to keep them apart.",
  );
  assert.ok(USER_APP_PASSWORD.startsWith("iCloud needs an app-specific password, never your Apple ID password"));
  assert.ok(USER_PRIVATE_ICAL.endsWith("The address reads the whole calendar: keep it secret. The VTA keeps only busy times."));
});

test("an offer reads as its blocks, with this extension's id filled in (vti_cal_132_an_offer_reads_as_its_blocks)", () => {
  const google = {
    provider: "google",
    available: true,
    flows: [],
    writes: true,
    readsBusy: true,
    notOffered: [
      { flow: "authorizationCode", redirectKind: "extension", reason: "redirectNotRegistered" },
      { flow: "deviceCode", reason: "deviceCodeUnsupported" },
    ],
  };
  const blocks = offerHelp(google, "abcdefghijklmnop");
  assert.equal(blocks.length, 2);
  assert.ok(blocks[0].operator.includes("Web application"));
  assert.ok(blocks[0].operator.includes("https://abcdefghijklmnop.chromiumapp.org/connectors"), "the real extension id, not a placeholder");
  assert.ok(!blocks[0].operator.includes("<extension-id>"));
  assert.equal(blocks[1].operator, null);
  assert.match(blocks[1].user, /no sign-in with a code/);

  // A 0.1 answer: `unavailableBecause` alone.
  const ms = { provider: "microsoft", available: false, unavailableBecause: "notConfigured", flows: [], writes: true, readsBusy: true };
  assert.equal(providerReason(ms), "noClient");
  assert.ok(offerHelp(ms)[0].operator.includes("Entra"));
  // 0.2's precise `reason` wins over `unavailableBecause`.
  assert.equal(providerReason({ ...ms, unavailableBecause: "notConfigured", reason: "builtinOff" }), "builtinOff");

  const share = shareWithOperator(offerHelp(ms, "abcdefghijklmnop")[0]);
  assert.match(share, /isn't offered \(reason: noClient\)/);
  assert.ok(share.includes("https://abcdefghijklmnop.chromiumapp.org/connectors"));
  assert.equal(withExtensionId("a <extension-id> b", undefined), "a <extension-id> b");
});
