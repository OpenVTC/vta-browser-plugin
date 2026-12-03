// Text a page supplied, made fit to show on a consent prompt.
//
// A prompt is a security control: what the member reads there is what they
// approve. Two ways page text can make it say something else:
//
//  - **Bidi and invisible format controls.** U+202E (right-to-left override)
//    and friends reorder what follows, so "pay alice" can render as something
//    else entirely, and zero-width characters can hide where one word ends.
//    They are removed, along with other control characters (newline and tab
//    are kept: a body is multi-line).
//  - **Length.** A prompt that shows the first 280 characters of a 1 MB body
//    has the member approve 999,720 characters they never saw. Callers pass a
//    bound well above anything a person reads, and the prompt scrolls; the cut,
//    if any, is marked.

/** Bidi embeddings/overrides/isolates, marks, zero-width and other invisible
 *  format characters, and C0/C1 controls other than tab and newline. */
const HIDDEN =
  /[\u0000-\u0008\u000B-\u001F\u007F-\u009F­؜᠎​-‏‪-‮⁠-⁤⁦-⁯﻿￹-￻]/g;

/** `s` with hidden characters removed and, past `max` characters, cut with
 *  a marker naming how much was left out. */
export function displayText(s: string, max = Number.POSITIVE_INFINITY): string {
  const clean = s.replace(HIDDEN, "");
  const chars = [...clean];
  if (chars.length <= max) return clean;
  return `${chars.slice(0, max).join("")}… [${chars.length - max} more characters not shown]`;
}

/** Whether `s` carries anything `displayText` would remove. */
export function hasHiddenText(s: string): boolean {
  HIDDEN.lastIndex = 0;
  return HIDDEN.test(s);
}
