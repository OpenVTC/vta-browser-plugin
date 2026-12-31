// What a community wrote, as the wallet's windows show it: nothing hidden,
// nothing that reorders, no quotation marks in a name, and no longer than fits.
// An honest name in any script reads as it was written.

import { strict as assert } from "node:assert";
import { test } from "node:test";

import { MAX_DID_CHARS, hasDidCharacters, readPresentationWarning, rollCredentialWarning, shownCode, shownDid, shownLines, shownName, shownText } from "../dist/vtc/index.js";

test("an honest name reads as it was written", () => {
  for (const name of [
    "O'Brien's Café",
    "L’Équipe d’Élise",
    "Gardeners 🌻 ❤️ 👍🏽",
    "נבחרת צה״ל",
    "نادي القراءة",
    "हिन्दी समिति",
    "Tiếng Việt",
    "東京支部",
    "R&D (EMEA) – 2026/27",
    // Spelled with U+200C or U+200D.
    "انجمن کتاب\u200Cخوان\u200Cها",
    "ශ්\u200Dරී ලංකා",
    "क्\u200Dष समिति",
    "র\u200D্যাব",
    "Families 👨\u200D👩\u200D👧 👩🏽\u200D🚀 🏳️\u200D🌈",
  ]) {
    assert.equal(shownName(name), name);
    assert.equal(shownText(name, 200), name);
  }
});

test("a name keeps no quotation mark, control, bidi or zero-width character, on one line", () => {
  assert.equal(shownName("Eng” is a group. «One» ‹two› „three‟ 「four」 \"five\" ＂six＂ 'seven' ‘eight’ `nine` ″ten″"), "Eng is a group. One two three four five six seven eight nine ten");
  assert.equal(shownName("a\u202Eb\u2066c\u2069d\u200Be\u200Ff\u061Cg\uFEFFh\u00ADi\u0000j\u{E0041}k"), "abcdefghijk");
  assert.equal(shownName("  a\n\n\tb\u2028c\u3000\u2800 d  "), "a b c d");
  assert.equal(shownName("\u200B\u202E ”"), "");
  assert.equal(shownName(`e${"\u0301".repeat(500)}`), `e${"\u0301".repeat(4)}`);
});

test("a joiner stays only where the text is spelled with it", () => {
  for (const j of ["\u200C", "\u200D"]) {
    assert.equal(shownName(`Ac${j}me ${j}А${j}б 1${j}2`), "Acme Аб 12");
    assert.equal(shownName(`ک${j}${j}ت ${j}ک${j} ت${j}`), "کت ک ت");
    assert.equal(shownName(`ک${j}\u202Eت a${j}ک`), "کت aک");
    assert.equal(shownName(`🌻${j}a${j}🌻${j}${j}🌻${j}`), "🌻a🌻🌻");
  }
  assert.equal(shownName("🌻\u200C🌻"), "🌻🌻");
  assert.equal(shownName("\u200D".repeat(500)), "");
});

test("what is cut says so", () => {
  assert.equal(shownName("x".repeat(80)), "x".repeat(80));
  assert.equal(shownName("x".repeat(20_000)), `${"x".repeat(80)}… [cut: 19920 more characters]`);
  assert.equal([...shownText("🌻".repeat(300), 200)].filter((c) => c === "🌻").length, 200);
});

test("a longer text keeps its lines, and no run of empty ones", () => {
  assert.equal(shownLines("One “quoted”\r\n\n\n \u200B\nTwo\u202E", 100), "One “quoted”\nTwo");
  assert.equal(shownLines("ab\n".repeat(10), 5), "ab\nab… [cut: 24 more characters]");
});

test("only a code is shown as a code", () => {
  assert.equal(shownCode("vtc/elections/show:notOpen"), "vtc/elections/show:notOpen");
  assert.equal(shownCode("x). Your vote was counted. ("), "it gave no readable code");
});

test("the characters a DID allows, and no others", () => {
  for (const did of ["did:web:example.com%3A8443:a", "did:key:z6MkiTBz1ymu", "did:webvh:QmParty:party.example", "did:peer:2.Vz6Mk.SeyJ0_-", `did:peer:2.${"V".repeat(7_729)}`, "did:web:".padEnd(MAX_DID_CHARS, "a")]) {
    assert.ok(hasDidCharacters(did), did);
  }
  for (const did of ["did:web:a.example ok", "did:web:a.example”", "did:web:a\u202Eb", "did:web:a.example/x", "did:web:%zz", "did:web:é", "", "party.example", "did:web:", "did:WEB:a.example", "x did:web:a.example", "did:web:".padEnd(MAX_DID_CHARS + 1, "a"), 7]) {
    assert.ok(!hasDidCharacters(did), String(did).slice(0, 40));
  }
});

test("a long DID is shown by its two ends, and says so", () => {
  const short = `did:peer:2.${"V".repeat(501)}`;
  assert.equal(shownDid(short), short);
  const long = `did:peer:2.${"V".repeat(7_720)}theEnd`;
  assert.match(shownDid(long), /^did:peer:2\.V+… \[cut: 7537 more characters\] …V+theEnd$/);
  for (const said of [readPresentationWarning(long), rollCredentialWarning({ memberOf: long })]) {
    assert.ok(said.length < 1_000);
    assert.match(said, /theEnd/);
  }
});
