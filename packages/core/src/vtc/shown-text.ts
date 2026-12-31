// Text a community wrote, made fit to stand in the wallet's own windows.
//
// For display only: nothing here changes a manifest, a ballot or anything
// signed. The windows show the result apart from the wallet's sentences, never
// inside one, so what the wallet says is the wallet's alone.

/** A letter of a script that spells with U+200C and U+200D. In any other, one
 *  between two letters changes nothing that shows, and so hides. */
const JOINING_LETTER = `(?=\\p{L})[${[
  "Arabic", "Syriac", "Mongolian", "Nko", "Devanagari", "Bengali", "Gurmukhi", "Gujarati", "Oriya",
  "Tamil", "Telugu", "Kannada", "Malayalam", "Sinhala", "Khmer", "Myanmar",
]
  .map((s) => `\\p{Script=${s}}`)
  .join("")}]`;
/** U+200C or U+200D, alone, between two such letters and their marks. */
const IN_SPELLING = `(?<=${JOINING_LETTER}\\p{M}{0,4})[\\u200C\\u200D](?=\\p{M}{0,4}${JOINING_LETTER})`;
/** U+200D, alone, between two emoji: one picture made of several. */
const IN_EMOJI = "(?<=\\p{Extended_Pictographic}[\\uFE0F\\p{Emoji_Modifier}]?)\\u200D(?=\\p{Extended_Pictographic})";
/** Controls, format characters (bidi, zero-width, tags) and whatever else shows
 *  as nothing. Not the variation selectors that make an emoji one, nor a joiner
 *  where the text is spelled with it. */
const HIDDEN = new RegExp(
  `(?![\\uFE0E\\uFE0F]|${IN_SPELLING}|${IN_EMOJI})[\\p{Cc}\\p{Cf}\\p{Cs}\\p{Default_Ignorable_Code_Point}]`,
  "gu",
);
const LINE_BREAKS = /[\t\n\v\f\r\u0085\u2028\u2029]+/g;
/** U+2800 is a letter that shows as a blank. */
const BLANKS = /[\s\u2800]+/gu;
/** More marks on one letter than any script writes: they run over other lines. */
const PILED_MARKS = /(\p{M}{4})\p{M}+/gu;
/** Quotation marks and what looks like one, but not an apostrophe (or a Hebrew
 *  gershayim) inside a word. */
const QUOTATION =
  /(?!(?<=[\p{L}\p{N}\p{M}])['\u2018\u2019\uFF07\u05F3\u05F4][\p{L}\p{N}])[\p{Quotation_Mark}`\u00B4\u02BA\u02DD\u02EE\u05F3\u05F4\u2032-\u2037\u275B-\u2760\u276E\u276F]/gu;

/** What a name in a consent window may take up. */
export const SHOWN_NAME_CHARS = 80;

/** `s` on one line, with nothing in it that does not show, cut past `max`
 *  characters with a mark that says so. */
export function shownText(s: string, max: number): string {
  return cut(oneLine(s), max);
}

/** {@link shownText} of a longer text, which keeps its line breaks but no empty
 *  lines. */
export function shownLines(s: string, max: number): string {
  return cut(s.split(/[\n\r\u2028\u2029]+/).map(oneLine).filter(Boolean).join("\n"), max);
}

function oneLine(s: string): string {
  return s
    .replace(LINE_BREAKS, " ")
    .replace(HIDDEN, "")
    .replace(BLANKS, " ")
    .replace(PILED_MARKS, "$1")
    .trim();
}

function cut(s: string, max: number): string {
  const chars = [...s];
  return chars.length <= max ? s : `${chars.slice(0, max).join("").trimEnd()}… [cut: ${chars.length - max} more characters]`;
}

/** {@link shownText} of what something is called: short, and without quotation
 *  marks, so it can neither close nor open one. */
export function shownName(s: string): string {
  return shownText(oneLine(s).replace(QUOTATION, ""), SHOWN_NAME_CHARS);
}

/** An error code as another party gave it, or words for one that is not a code. */
export function shownCode(code: string): string {
  return /^[A-Za-z0-9._:/-]{1,200}$/.test(code) ? code : "it gave no readable code";
}

/** The longest DID the wallet takes: what the Trust Task specifications give a
 *  DID member. A post-quantum `did:peer:2` carries its keys and services in
 *  itself, and has about 5,100 to 7,740 characters. */
export const MAX_DID_CHARS = 8192;

/** What a DID, or one part of it, may take up in a window. */
const SHOWN_DID_CHARS = 512;

/** `did`, or a part of one, cut in the middle where it is too long to read,
 *  with a mark that says so. Both ends stay. */
export function shownDid(did: string): string {
  if (did.length <= SHOWN_DID_CHARS) return did;
  return `${did.slice(0, 160)}… [cut: ${did.length - 200} more characters] …${did.slice(-40)}`;
}

/** Whether `v` is `did:<method>:` and then only the characters a DID allows
 *  (W3C DID Core 3.1), and at most {@link MAX_DID_CHARS} of them. */
export function hasDidCharacters(v: unknown): v is string {
  return typeof v === "string" && v.length <= MAX_DID_CHARS && /^did:[a-z0-9]+:(?:[A-Za-z0-9._:-]|%[0-9A-Fa-f]{2})+$/.test(v);
}
