// What a consent prompt shows of page-supplied text (src/prompt-text.ts).

import { test } from "node:test";
import assert from "node:assert/strict";

import { displayText, hasHiddenText } from "../src/prompt-text.ts";

test("bidi overrides, isolates and invisible characters are removed; newlines and tabs kept", () => {
  const sneaky = "pay ‮ecila‬​ to⁦ bob⁩\n\tthanks\u0007";
  assert.equal(displayText(sneaky), "pay ecila to bob\n\tthanks");
  assert.equal(hasHiddenText(sneaky), true);
  assert.equal(hasHiddenText("plain text\n"), false);
});

test("past the bound the cut is marked with how much was left out", () => {
  assert.equal(displayText("abcdef", 3), "abc… [3 more characters not shown]");
  assert.equal(displayText("abc", 3), "abc");
});
