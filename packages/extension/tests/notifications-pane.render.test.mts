// The Notifications pane shows a party a notification names only once it is
// known to be a DID: what stands in its place is the wallet's own words.

import { test } from "node:test";
import assert from "node:assert/strict";
import { h, render } from "./harness/dom.mjs";
import { NotificationCard, Party } from "../src/manager/panes/notifications.js";

test("a party is shown where it is named by a DID", async () => {
  const did = "did:web:party.example";
  const screen = await render(h(Party, { value: did }));
  const [html, link] = [screen.container.innerHTML, screen.container.querySelector("a") !== null];
  await screen.unmount();
  assert.match(html, /party\.example/);
  assert.ok(link, "it leads to the DID's mail");
});

test("a party named by anything else is not shown", async () => {
  for (const value of ["did:web:a.example\u2800and\u2800more", "did:web:a\u202Eexample", "did:web:a.example/x", "a.example"]) {
    const screen = await render(h(Party, { value }));
    const [text, html] = [screen.container.textContent, screen.container.innerHTML];
    await screen.unmount();
    assert.equal(text, "not named by a DID");
    assert.doesNotMatch(html, /example/);
  }
});

test("a notification of an unknown kind has the wallet's heading, with the received words in their own fields", async () => {
  const party = "did:web:party.example";
  const item = {
    contextId: "ctx",
    recordId: "r1",
    addressee: party,
    originator: party,
    relayedBy: [],
    receivedAt: "2026-11-02T10:00:00Z",
    state: "held",
    notification: {
      kind: "org.example:You\u202E won",
      status: "available",
      audience: party,
      subject: { id: "agm\u202E-2027" + "x".repeat(500), heldBy: party, openWith: "" },
    },
  };
  const screen = await render(h(NotificationCard, { parties: new Map(), item, onDismissed() {} } as never));
  const text = screen.container.textContent!;
  const heading = screen.container.querySelector("strong")!.textContent;
  await screen.unmount();
  assert.equal(heading, "Notification");
  assert.match(text, /Its kind, as receivedorg\.example:You won/);
  assert.match(text, /Its identifieragm-2027x+… \[cut: \d+ more characters\]/);
});
