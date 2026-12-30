// The Notifications pane shows a party a notification names only once it is
// known to be a DID: what stands in its place is the wallet's own words.

import { test } from "node:test";
import assert from "node:assert/strict";
import { h, render } from "./harness/dom.mjs";
import { Party } from "../src/manager/panes/notifications.js";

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
